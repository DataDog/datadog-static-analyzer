use getopts::{Fail, Options};
use kernel::constants::{CARGO_VERSION, VERSION};
use rocket::tokio::sync::mpsc::{channel, Sender};
use rocket::tokio::time::sleep;
use rocket::{Build, Rocket, Shutdown};
use std::path::PathBuf;
use std::time::Duration;
use std::{env, process, thread};
use thiserror::Error;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::RollingFileAppender;
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

use crate::datadog_static_analyzer_server::error_codes::{
    ERROR_CHANNEL_DISCONNECTED, ERROR_SHUTDOWN_FAILURE,
};
use crate::datadog_static_analyzer_server::rule_cache::RuleCache;
use crate::RULE_CACHE;

use super::state::ServerState;
use super::utils::get_current_timestamp_ms;

fn print_usage(program: &str, opts: &Options) {
    let brief = format!("Usage: {} [options]", program);
    print!("{}", opts.usage(&brief));
}

fn get_opts() -> Options {
    let mut opts = Options::new();
    opts.optopt(
        "s",
        "static",
        "directory for static files",
        "/path/to/directory",
    );
    opts.optopt("p", "port", "Port to run the server on", "8000");
    opts.optopt("a", "address", "Address to listen on", "127.0.0.1");
    opts.optopt(
        "k",
        "keep-alive-timeout",
        "How many seconds without a request the server will exit",
        "90",
    );
    opts.optflag("e", "enable-shutdown", "Enables the shutdown endpoint");
    opts.optflag("h", "help", "Print this help");
    opts.optflag("v", "version", "Shows the tool version");
    opts.optflag("c", "use-rules-cache", "Pre-compile and cache rules");
    opts.optflag(
        "",
        "isolate-js-runtime",
        "Run each /analyze request in a new JavaScript runtime so that state changed by one request's rules \
        cannot affect later requests. Rules within the same request still share a runtime. \
        Adds a few milliseconds of setup to each request.",
    );

    opts.optopt(
        "l",
        "logs",
        "Enables log rotation and saves logs to a file in a system temp folder. Options: minutely, hourly, daily",
        "[minutely, hourly, daily]",
    );

    opts.optopt(
        "d",
        "logs-dir",
        "Allows to define the directory where the logs will be saved",
        "/tmp/static-analysis-server",
    );

    opts.optopt(
        "",
        "rule-timeout-ms",
        "how long a rule can run before being killed, in milliseconds",
        "1000",
    );

    opts
}

fn get_default_log_dir() -> PathBuf {
    let path = "static-analysis-server/logs";
    #[cfg(unix)]
    {
        PathBuf::from(format!("/tmp/{path}"))
    }
    #[cfg(windows)]
    {
        let mut log_dir = std::env::var("TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                // Fallback in case TEMP is not set
                PathBuf::from("C:\\Temp")
            });
        log_dir.push(path);
        log_dir
    }
}

#[derive(Debug, Error)]
pub enum CliError {
    #[error("Error parsing arguments: {0:?}")]
    Parsing(#[from] Fail),
    #[error("Invalid port argument {0:?}. It must be a number.")]
    InvalidPort(String),
    #[error("Invalid address argument {0:?}.")]
    InvalidAddress(String),
    #[error("Invalid log argument: {0}. It must be 'minutely', 'hourly' or 'daily'.")]
    InvalidLogRolling(String),
    #[error("Invalid timeout argument {0:?}. It must be a number.")]
    InvalidTimeout(String),
}

fn try_to_file_appender(
    value: String,
    log_dir: PathBuf,
    file_name_prefix: String,
) -> Result<RollingFileAppender, CliError> {
    match value.to_lowercase().as_ref() {
        "minutely" => Ok(tracing_appender::rolling::minutely(
            log_dir,
            file_name_prefix,
        )),
        "hourly" => Ok(tracing_appender::rolling::hourly(log_dir, file_name_prefix)),
        "daily" => Ok(tracing_appender::rolling::daily(log_dir, file_name_prefix)),
        _ => Err(CliError::InvalidLogRolling(value)),
    }
}

pub enum RocketPreparation {
    ServerInfo {
        rocket: Box<Rocket<Build>>,
        state: ServerState,
        tx_rocket_shutdown: Sender<Shutdown>,
        guards: Vec<WorkerGuard>,
    },
    NoServerInteraction,
}

/// Prepares the rocket and sets the configuration and the shared state.
///
/// # Panics
///
/// This function can panic or end the process in the case keep-alive is on and:
/// -  graceful exit doesn't work (abort)
///
pub fn prepare_rocket(tx_keep_alive_error: Sender<i32>) -> Result<RocketPreparation, CliError> {
    let args: Vec<String> = env::args().collect();
    let program = &args[0];
    let opts = get_opts();

    let matches = opts.parse(&args[1..])?;

    if matches.opt_present("v") {
        println!("Version: {}, revision: {}", CARGO_VERSION, VERSION);
        return Ok(RocketPreparation::NoServerInteraction);
    }

    if matches.opt_present("h") {
        print_usage(program, &opts);
        return Ok(RocketPreparation::NoServerInteraction);
    }

    let (non_blocking_stdout, stdout_guard) = tracing_appender::non_blocking(std::io::stdout());
    let (non_blocking_stderr, stderr_guard) = tracing_appender::non_blocking(std::io::stderr());
    let stdouterr = non_blocking_stderr
        .with_max_level(tracing::Level::WARN)
        .or_else(non_blocking_stdout);
    let stdouterr_layer = tracing_subscriber::fmt::layer().with_writer(stdouterr);

    // initialize the tracing subscriber here as we're only interested in the server logs not the other CLI instructions
    let builder = tracing_subscriber::registry()
        .with(EnvFilter::from_default_env())
        .with(stdouterr_layer);

    let guards = if let Some(log_rolling) = matches.opt_str("l") {
        // tracing with logs
        let log_dir = matches
            .opt_str("d")
            .map_or_else(get_default_log_dir, std::convert::Into::into);
        let file_appender = try_to_file_appender(
            log_rolling,
            log_dir,
            format!("server.{}.log", std::process::id()),
        )?;
        let (non_blocking_file, file_guard) = tracing_appender::non_blocking(file_appender);

        let file_layer = tracing_subscriber::fmt::layer()
            .with_writer(non_blocking_file)
            .json();

        builder.with(file_layer).init();
        vec![file_guard, stdout_guard, stderr_guard]
    } else {
        builder.init();
        vec![stdout_guard, stderr_guard]
    };

    // server state
    tracing::debug!("Preparing the server state and rocket configuration");

    let timeout = matches
        .opt_str("rule-timeout-ms")
        .map(|val| {
            val.parse::<u64>()
                .map(Duration::from_millis)
                .map_err(|_| CliError::InvalidTimeout(val))
        })
        .transpose()?;

    let mut server_state =
        ServerState::new(matches.opt_str("s"), matches.opt_present("e"), timeout);

    // Create a cache for rules, if requested
    if matches.opt_present("use-rules-cache") {
        RULE_CACHE.set(RuleCache::new()).expect("should init once");
        server_state.is_rule_cache_enabled = true;
    }

    server_state.is_js_runtime_isolation_enabled = matches.opt_present("isolate-js-runtime");
    if server_state.is_js_runtime_isolation_enabled {
        // (Logged as a warning so that it is printed with the default log filter, letting operators
        // confirm the setting. The disabled case is logged at info to avoid adding output to
        // existing deployments, such as IDEs.)
        tracing::warn!(
            "JavaScript runtime isolation is enabled: each /analyze request uses a new runtime"
        );
    } else {
        tracing::info!(
            "JavaScript runtime isolation is disabled: /analyze requests re-use a runtime per worker thread"
        );
    }

    let mut rocket_configuration = rocket::config::Config {
        // disable rocket colors and emojis if we're logging to a file as we will be using json format
        cli_colors: !matches.opt_present("l"),
        ..Default::default()
    };

    // set up the port if present
    if let Some(port_str) = matches.opt_str("p") {
        rocket_configuration.port = match port_str.parse::<u16>() {
            Ok(port) => port,
            Err(e) => {
                tracing::error!(error=?e, port=port_str, "Error trying to parse the address");
                return Err(CliError::InvalidPort(port_str));
            }
        };
        tracing::debug!("Port set to {port_str}");
    }

    // set up the address if present
    if let Some(addr) = matches.opt_str("a") {
        rocket_configuration.address = match addr.parse() {
            Ok(parsed_addr) => parsed_addr,
            Err(e) => {
                tracing::error!(error=?e, address=addr, "Error trying to parse the address");
                return Err(CliError::InvalidAddress(addr));
            }
        };
        tracing::debug!("Address set to {addr}");
    }

    // channel used to send the shutdown handler so that we can exit the server gracefully
    let (tx_rocket_shutdown, mut rx_rocket_shutdown) = channel::<Shutdown>(1);

    // if we set up the keepalive mechanism (option -k)
    //   1. Get the timeout value as parameter
    //   2. Start the thread that checks every 5 seconds if we should exit the server
    if matches.opt_present("k") {
        if let Some(timeout_sec) = matches.opt_str("k").and_then(|k| k.parse::<u128>().ok()) {
            tracing::info!("Keep alive is set to {timeout_sec} seconds");
            // this will ensure that the keep-alive fairing is added, which is going to be the one
            // updating the `last_ping_request_timestamp_ms`.
            server_state.is_keepalive_enabled = true;

            let timeout_ms = timeout_sec * 1000;
            let last_ping_request_timestamp_ms =
                server_state.last_ping_request_timestamp_ms.clone();

            // thread that periodically checks if we should exit the server
            rocket::tokio::spawn(async move {
                if let Some(shutdown_handle) = rx_rocket_shutdown.recv().await {
                    tracing::info!("Starting the keep alive loop");

                    loop {
                        // get the latest request timestamp and the current one
                        // remember that the `last_ping_request_timestamp_ms` state will be written by a fairing on every successful request
                        let latest_timestamp = last_ping_request_timestamp_ms
                            .try_read()
                            .map(|x| *x)
                            .unwrap_or_default();

                        let current_timestamp = get_current_timestamp_ms();

                        if latest_timestamp > 0 && current_timestamp > latest_timestamp + timeout_ms
                        {
                            tracing::info!("Exiting because of timeout. Trying to exit gracefully");
                            shutdown_handle.notify();
                            // we give 10 seconds for the process to terminate
                            // if it does not, we abort
                            sleep(Duration::from_secs(10)).await;
                            tracing::error!(
                                "No graceful exit on first attempt. Trying another channel"
                            );
                            // signal the main thread to kill itself. wait for 10 secs and use abort if needed.
                            let _ = tx_keep_alive_error.send(ERROR_SHUTDOWN_FAILURE).await;
                            thread::sleep(Duration::from_secs(10));
                            tracing::error!(
                                "No graceful exit on suicide channel.  Aborting the process"
                            );
                            process::abort();
                        }
                        thread::sleep(Duration::from_secs(5));
                    }
                } else {
                    tracing::error!("CRITICAL: The channel has disconnected");
                    // if the channel dies we're going to exit the process with a custom error code.
                    let _ = tx_keep_alive_error.send(ERROR_CHANNEL_DISCONNECTED).await;
                };
            });
        }
    }

    let state = server_state.clone();
    let rocket = rocket::custom(rocket_configuration).manage(state);

    Ok(RocketPreparation::ServerInfo {
        rocket: Box::new(rocket),
        state: server_state,
        tx_rocket_shutdown,
        guards,
    })
}
