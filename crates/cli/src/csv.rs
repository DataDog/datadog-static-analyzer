use csv::Writer;
use kernel::model::rule::{RuleCategory, RuleResult, RuleSeverity};
use secrets::model::secret_result::SecretResult;

pub fn generate_csv_results(
    rule_results: &Vec<RuleResult>,
    secrets_results: &[SecretResult],
) -> String {
    let mut wtr = Writer::from_writer(vec![]);
    wtr.write_record([
        "filename",
        "rule",
        "category",
        "severity",
        "message",
        "start_line",
        "start_col",
        "end_line",
        "end_col",
        "is_filtered_by_ast",
    ])
    .expect("csv serialization without issue");

    for r in rule_results {
        for v in r.violations.iter().filter(|v| !v.is_suppressed) {
            wtr.write_record(&[
                r.filename.to_string(),
                r.rule_name.to_string(),
                v.category.to_string(),
                v.severity.to_string(),
                v.message.to_string(),
                v.start.line.to_string(),
                v.start.col.to_string(),
                v.end.line.to_string(),
                v.end.col.to_string(),
                "N/A".to_string(),
            ])
            .expect("csv serialization without issue for violation");
        }
    }

    for r in secrets_results {
        for v in r.matches.iter().filter(|v| !v.is_suppressed) {
            wtr.write_record(&[
                r.filename.to_string(),
                r.rule_name.to_string(),
                RuleCategory::Security.to_string(),
                RuleSeverity::Error.to_string(),
                r.message.to_string(),
                v.start.line.to_string(),
                v.start.col.to_string(),
                v.end.line.to_string(),
                v.end.col.to_string(),
                v.is_filtered_by_ast.to_string(),
            ])
            .expect("csv serialization without issue for violation");
        }
    }

    String::from_utf8(wtr.into_inner().expect("generate CSV file")).expect("generate CSV file")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use kernel::model::rule::{RuleCategory, RuleSeverity};
    use kernel::model::violation::Violation;
    use secrets::model::secret_result::{SecretResultMatch, SecretValidationStatus};
    use secrets::model::secret_rule::RulePriority;

    // execution time must be more than 0
    #[test]
    fn test_export_csv() {
        let res_no_result = generate_csv_results(&vec![], &vec![]);
        assert_eq!(
            res_no_result,
            "filename,rule,category,severity,message,start_line,start_col,end_line,end_col,is_filtered_by_ast\n"
        );
        let res_with_result = generate_csv_results(
            &vec![RuleResult {
                rule_name: "myrule".to_string(),
                filename: "filename".to_string(),
                violations: vec![Violation {
                    start: common::model::position::Position { line: 10, col: 12 },
                    end: common::model::position::Position { line: 12, col: 10 },
                    message: "message".to_string(),
                    severity: RuleSeverity::Error,
                    category: RuleCategory::Performance,
                    fixes: vec![],
                    taint_flow: None,
                    is_suppressed: false,
                }],
                errors: vec![],
                execution_error: None,
                output: None,
                execution_time: Duration::from_millis(10),
                query_node_time: Duration::ZERO,
                parsing_time: Duration::ZERO,
            }],
            &vec![],
        );
        assert_eq!(res_with_result, "filename,rule,category,severity,message,start_line,start_col,end_line,end_col,is_filtered_by_ast\nfilename,myrule,performance,error,message,10,12,12,10,N/A\n");
    }

    #[test]
    fn test_export_csv_secrets() {
        let res = generate_csv_results(
            &vec![],
            &vec![SecretResult {
                rule_id: "rule-id".to_string(),
                rule_name: "secret-rule".to_string(),
                filename: "filename".to_string(),
                message: "message".to_string(),
                priority: RulePriority::High,
                matches: vec![
                    SecretResultMatch {
                        start: common::model::position::Position { line: 10, col: 12 },
                        end: common::model::position::Position { line: 12, col: 10 },
                        start_index: 0,
                        end_index: 1,
                        validation_status: SecretValidationStatus::NotValidated,
                        is_suppressed: false,
                        is_filtered_by_ast: true,
                    },
                    SecretResultMatch {
                        start: common::model::position::Position { line: 20, col: 5 },
                        end: common::model::position::Position { line: 20, col: 30 },
                        start_index: 0,
                        end_index: 1,
                        validation_status: SecretValidationStatus::NotValidated,
                        is_suppressed: false,
                        is_filtered_by_ast: false,
                    },
                ],
            }],
        );
        assert_eq!(
            res,
            "filename,rule,category,severity,message,start_line,start_col,end_line,end_col,is_filtered_by_ast\n\
filename,secret-rule,security,error,message,10,12,12,10,true\n\
filename,secret-rule,security,error,message,20,5,20,30,false\n"
        );
    }
}
