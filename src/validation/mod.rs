//! Input validation helpers.
//!
//! Validation returns normalized values (trimmed name, trimmed lowercase
//! email) so the service layer and database always see clean data.

use chrono::{DateTime, NaiveDate, Utc};
use thiserror::Error;

use crate::{dto::ListTasksQuery, models::TaskStatus};

pub const MAX_NAME_LENGTH: usize = 255;
pub const MAX_EMAIL_LENGTH: usize = 255;
pub const MIN_PASSWORD_LENGTH: usize = 8;
pub const MAX_PASSWORD_LENGTH: usize = 128;
pub const MAX_TASK_TITLE_LENGTH: usize = 255;
pub const MAX_TASK_DESCRIPTION_LENGTH: usize = 5000;
pub const DEFAULT_PAGE: u64 = 1;
pub const DEFAULT_PER_PAGE: u64 = 10;
pub const MAX_PER_PAGE: u64 = 100;

const MAX_EMAIL_LOCAL_LENGTH: usize = 64;
const MAX_EMAIL_DOMAIN_LENGTH: usize = 253;
const MAX_DOMAIN_LABEL_LENGTH: usize = 63;

/// Reasons an input value can be rejected.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("Name is required")]
    NameRequired,

    #[error("Name must not exceed {MAX_NAME_LENGTH} characters")]
    NameTooLong,

    #[error("Email is required")]
    EmailRequired,

    #[error("Email must not exceed {MAX_EMAIL_LENGTH} characters")]
    EmailTooLong,

    #[error("Email format is invalid")]
    EmailInvalid,

    #[error("Password is required")]
    PasswordRequired,

    #[error("Password must be at least {MIN_PASSWORD_LENGTH} characters")]
    PasswordTooShort,

    #[error("Password must not exceed {MAX_PASSWORD_LENGTH} characters")]
    PasswordTooLong,

    #[error("Password must include lowercase, uppercase, digit, and special character")]
    PasswordTooWeak,

    #[error("Title is required")]
    TitleRequired,

    #[error("Title must not exceed {MAX_TASK_TITLE_LENGTH} characters")]
    TitleTooLong,

    #[error("Description must not exceed {MAX_TASK_DESCRIPTION_LENGTH} characters")]
    DescriptionTooLong,

    #[error("Page must be a positive integer")]
    InvalidPage,

    #[error("Page is too large")]
    PageTooLarge,

    #[error("per_page must be a positive integer")]
    InvalidPerPage,

    #[error("per_page must not exceed {MAX_PER_PAGE}")]
    PerPageTooLarge,

    #[error("Invalid status filter")]
    InvalidStatusFilter,

    #[error("Invalid sort_by value")]
    InvalidSortBy,

    #[error("Invalid sort_order value")]
    InvalidSortOrder,

    #[error("Invalid due_date_from format; expected YYYY-MM-DD")]
    InvalidDueDateFrom,

    #[error("Invalid due_date_to format; expected YYYY-MM-DD")]
    InvalidDueDateTo,

    #[error("due_date_from must not be after due_date_to")]
    InvalidDueDateRange,
}

/// Allowlisted task sort fields. The `as_sql` fragments are fixed strings,
/// never derived from client input, so they are safe to place in `ORDER BY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskSortField {
    CreatedAt,
    UpdatedAt,
    DueDate,
    Title,
}

impl TaskSortField {
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::UpdatedAt => "updated_at",
            Self::DueDate => "due_date",
            Self::Title => "title",
        }
    }
}

/// Allowlisted SQL sort direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskSortOrder {
    Asc,
    Desc,
}

impl TaskSortOrder {
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

/// Normalized and validated parameters for `GET /api/v1/tasks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTaskListQuery {
    pub page: u64,
    pub per_page: u64,
    pub offset: i64,
    pub status: Option<TaskStatus>,
    pub search: Option<String>,
    pub sort_by: TaskSortField,
    pub sort_order: TaskSortOrder,
    /// Inclusive lower bound at `00:00:00 UTC` of the requested date.
    pub due_date_from: Option<DateTime<Utc>>,
    /// Exclusive upper bound at `00:00:00 UTC` of the day after the
    /// requested `due_date_to`, giving an inclusive whole-day boundary.
    pub due_date_to_exclusive: Option<DateTime<Utc>>,
}

/// Validate a name and return the trimmed value.
pub fn validate_name(raw: &str) -> Result<String, ValidationError> {
    let name = raw.trim();

    if name.is_empty() {
        return Err(ValidationError::NameRequired);
    }

    if name.chars().count() > MAX_NAME_LENGTH {
        return Err(ValidationError::NameTooLong);
    }

    Ok(name.to_owned())
}

/// Validate an email address and return a trimmed, lowercase value.
///
/// The validation is intentionally strict-but-reasonable: a non-empty
/// local part, a dotted domain with valid labels, and an alphabetic TLD
/// of at least two characters. Emails are normalized to lowercase so
/// that uniqueness checks are case-insensitive.
pub fn validate_email(raw: &str) -> Result<String, ValidationError> {
    let email = raw.trim().to_ascii_lowercase();

    if email.is_empty() {
        return Err(ValidationError::EmailRequired);
    }

    if email.len() > MAX_EMAIL_LENGTH {
        return Err(ValidationError::EmailTooLong);
    }

    let Some((local, domain)) = email.split_once('@') else {
        return Err(ValidationError::EmailInvalid);
    };

    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return Err(ValidationError::EmailInvalid);
    }

    if local.len() > MAX_EMAIL_LOCAL_LENGTH
        || domain.len() > MAX_EMAIL_DOMAIN_LENGTH
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.chars().all(is_valid_local_char)
    {
        return Err(ValidationError::EmailInvalid);
    }

    let labels: Vec<&str> = domain.split('.').collect();

    if labels.len() < 2 {
        return Err(ValidationError::EmailInvalid);
    }

    for label in &labels {
        if label.is_empty()
            || label.len() > MAX_DOMAIN_LABEL_LENGTH
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(ValidationError::EmailInvalid);
        }
    }

    let Some(tld) = labels.last() else {
        return Err(ValidationError::EmailInvalid);
    };

    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(ValidationError::EmailInvalid);
    }

    Ok(email)
}

fn is_valid_local_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
}

/// Validate a plaintext password against the registration policy.
///
/// Passwords are never trimmed or normalized: what the user typed is used
/// exactly as the input to Argon2. The policy requires reasonable length
/// plus lowercase, uppercase, digit, and special-character classes.
/// Length is measured in Unicode scalar values (`chars`), consistent with
/// the login length check.
pub fn validate_password(raw: &str) -> Result<(), ValidationError> {
    if raw.is_empty() {
        return Err(ValidationError::PasswordRequired);
    }

    let length = raw.chars().count();
    if length < MIN_PASSWORD_LENGTH {
        return Err(ValidationError::PasswordTooShort);
    }
    if length > MAX_PASSWORD_LENGTH {
        return Err(ValidationError::PasswordTooLong);
    }

    let has_lowercase = raw.chars().any(|c| c.is_ascii_lowercase());
    let has_uppercase = raw.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = raw.chars().any(|c| c.is_ascii_digit());
    let has_special = raw
        .chars()
        .any(|c| !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control());

    if !(has_lowercase && has_uppercase && has_digit && has_special) {
        return Err(ValidationError::PasswordTooWeak);
    }

    Ok(())
}

/// Validate the length of a password supplied to login.
///
/// Login must not enforce registration strength rules (existing accounts
/// may predate a policy change), but it enforces the same maximum length
/// before any Argon2 work is scheduled. The limit uses Unicode scalar
/// values, matching [`validate_password`].
pub fn validate_login_password(raw: &str) -> Result<(), ValidationError> {
    if raw.is_empty() {
        return Err(ValidationError::PasswordRequired);
    }
    if raw.chars().count() > MAX_PASSWORD_LENGTH {
        return Err(ValidationError::PasswordTooLong);
    }
    Ok(())
}

/// Validate a task title and return the trimmed value.
pub fn validate_task_title(raw: &str) -> Result<String, ValidationError> {
    let title = raw.trim();

    if title.is_empty() {
        return Err(ValidationError::TitleRequired);
    }

    if title.chars().count() > MAX_TASK_TITLE_LENGTH {
        return Err(ValidationError::TitleTooLong);
    }

    Ok(title.to_owned())
}

/// Validate and trim an optional task description.
///
/// A missing description stays `None`. A whitespace-only description is
/// normalized to `None` so the database stores no meaningless blank text.
pub fn validate_task_description(raw: Option<String>) -> Result<Option<String>, ValidationError> {
    let Some(description) = raw else {
        return Ok(None);
    };

    let description = description.trim();
    if description.is_empty() {
        return Ok(None);
    }

    if description.chars().count() > MAX_TASK_DESCRIPTION_LENGTH {
        return Err(ValidationError::DescriptionTooLong);
    }

    Ok(Some(description.to_owned()))
}

/// Validate and normalize all filter/sort/pagination query parameters for
/// `GET /api/v1/tasks`.
pub fn validate_task_list_query(
    raw: &ListTasksQuery,
) -> Result<ValidatedTaskListQuery, ValidationError> {
    let page = parse_positive_u64(
        raw.page.as_deref(),
        DEFAULT_PAGE,
        ValidationError::InvalidPage,
    )?;
    let per_page = parse_positive_u64(
        raw.per_page.as_deref(),
        DEFAULT_PER_PAGE,
        ValidationError::InvalidPerPage,
    )?;
    if per_page > MAX_PER_PAGE {
        return Err(ValidationError::PerPageTooLarge);
    }

    // Protect OFFSET calculation from overflow on very large pages. The
    // bound is PostgreSQL's BIGINT (i64) limit.
    let offset_u64 = page
        .checked_sub(1)
        .and_then(|value| value.checked_mul(per_page))
        .ok_or(ValidationError::PageTooLarge)?;
    let offset = i64::try_from(offset_u64).map_err(|_| ValidationError::PageTooLarge)?;

    let status = match raw.status.as_deref() {
        None => None,
        Some(value) => Some(
            TaskStatus::try_from(value.trim()).map_err(|_| ValidationError::InvalidStatusFilter)?,
        ),
    };

    let search = raw
        .search
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);

    let sort_by = match raw.sort_by.as_deref().map(str::trim) {
        None => TaskSortField::CreatedAt,
        Some("created_at") => TaskSortField::CreatedAt,
        Some("updated_at") => TaskSortField::UpdatedAt,
        Some("due_date") => TaskSortField::DueDate,
        Some("title") => TaskSortField::Title,
        Some(_) => return Err(ValidationError::InvalidSortBy),
    };

    let sort_order = match raw.sort_order.as_deref().map(str::trim) {
        None => TaskSortOrder::Desc,
        Some("asc") => TaskSortOrder::Asc,
        Some("desc") => TaskSortOrder::Desc,
        Some(_) => return Err(ValidationError::InvalidSortOrder),
    };

    let due_date_from_date = match raw.due_date_from.as_deref() {
        None => None,
        Some(value) => Some(parse_iso_date(value).ok_or(ValidationError::InvalidDueDateFrom)?),
    };

    let due_date_to_date = match raw.due_date_to.as_deref() {
        None => None,
        Some(value) => Some(parse_iso_date(value).ok_or(ValidationError::InvalidDueDateTo)?),
    };

    if let (Some(from), Some(to)) = (due_date_from_date, due_date_to_date)
        && from > to
    {
        return Err(ValidationError::InvalidDueDateRange);
    }

    let due_date_from = due_date_from_date.map(|date| {
        date.and_hms_opt(0, 0, 0)
            .expect("midnight is valid")
            .and_utc()
    });

    let due_date_to_exclusive = match due_date_to_date {
        Some(date) => {
            let next_day = date.succ_opt().ok_or(ValidationError::InvalidDueDateTo)?;
            Some(
                next_day
                    .and_hms_opt(0, 0, 0)
                    .expect("midnight is valid")
                    .and_utc(),
            )
        }
        None => None,
    };

    Ok(ValidatedTaskListQuery {
        page,
        per_page,
        offset,
        status,
        search,
        sort_by,
        sort_order,
        due_date_from,
        due_date_to_exclusive,
    })
}

fn parse_positive_u64(
    raw: Option<&str>,
    default: u64,
    invalid: ValidationError,
) -> Result<u64, ValidationError> {
    let Some(raw) = raw else {
        return Ok(default);
    };

    let raw = raw.trim();
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid);
    }

    match raw.parse::<u64>() {
        Ok(value) if value > 0 => Ok(value),
        _ => Err(invalid),
    }
}

/// Strictly parse an ISO 8601 calendar date in `YYYY-MM-DD` format.
fn parse_iso_date(raw: &str) -> Option<NaiveDate> {
    let value = raw.trim();
    let bytes = value.as_bytes();

    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }

    let digits_in_place = bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit());
    if !digits_in_place {
        return None;
    }

    NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_name_is_trimmed() {
        assert_eq!(validate_name("  Alice  ").unwrap(), "Alice");
    }

    #[test]
    fn blank_name_is_rejected() {
        assert_eq!(validate_name("   "), Err(ValidationError::NameRequired));
    }

    #[test]
    fn long_name_is_rejected() {
        let name = "a".repeat(MAX_NAME_LENGTH + 1);
        assert_eq!(validate_name(&name), Err(ValidationError::NameTooLong));
    }

    #[test]
    fn email_is_normalized() {
        assert_eq!(
            validate_email("  Alice@Example.COM ").unwrap(),
            "alice@example.com"
        );
    }

    #[test]
    fn blank_email_is_rejected() {
        assert_eq!(validate_email("   "), Err(ValidationError::EmailRequired));
    }

    #[test]
    fn invalid_emails_are_rejected() {
        for email in [
            "plain-address",
            "user@",
            "@example.com",
            "user@example",
            "user@example..com",
            "user@-example.com",
            "user@example.c",
            "user name@example.com",
        ] {
            assert_eq!(
                validate_email(email),
                Err(ValidationError::EmailInvalid),
                "expected {email:?} to be rejected"
            );
        }
    }

    #[test]
    fn strong_password_is_accepted() {
        assert!(validate_password("StrongPassword123!").is_ok());
    }

    #[test]
    fn task_title_is_trimmed_and_validated() {
        assert_eq!(validate_task_title("  Buy milk  ").unwrap(), "Buy milk");
        assert_eq!(
            validate_task_title("   "),
            Err(ValidationError::TitleRequired)
        );
        let too_long = "a".repeat(MAX_TASK_TITLE_LENGTH + 1);
        assert_eq!(
            validate_task_title(&too_long),
            Err(ValidationError::TitleTooLong)
        );
    }

    #[test]
    fn task_description_is_trimmed_and_empty_becomes_none() {
        assert_eq!(validate_task_description(None).unwrap(), None);
        assert_eq!(
            validate_task_description(Some("  \t\n ".to_string())).unwrap(),
            None
        );
        assert_eq!(
            validate_task_description(Some("  Some details  ".to_string())).unwrap(),
            Some("Some details".to_string())
        );
        let too_long = Some("x".repeat(MAX_TASK_DESCRIPTION_LENGTH + 1));
        assert_eq!(
            validate_task_description(too_long),
            Err(ValidationError::DescriptionTooLong)
        );
    }

    #[test]
    fn weak_passwords_are_rejected() {
        assert_eq!(
            validate_password(""),
            Err(ValidationError::PasswordRequired)
        );
        assert_eq!(
            validate_password("Short1!"),
            Err(ValidationError::PasswordTooShort)
        );
        for password in [
            "alllowercase123!",
            "ALLUPPERCASE123!",
            "NoDigitsHere!!",
            "NoSpecialChars123",
        ] {
            assert_eq!(
                validate_password(password),
                Err(ValidationError::PasswordTooWeak),
                "expected {password:?} to be rejected"
            );
        }
        let too_long = format!("Aa1!{}", "x".repeat(MAX_PASSWORD_LENGTH));
        assert_eq!(
            validate_password(&too_long),
            Err(ValidationError::PasswordTooLong)
        );
    }

    #[test]
    fn login_password_validation_checks_required_and_maximum_length() {
        assert_eq!(
            validate_login_password(""),
            Err(ValidationError::PasswordRequired)
        );
        assert_eq!(validate_login_password("short"), Ok(()));
        assert_eq!(
            validate_login_password(&"x".repeat(MAX_PASSWORD_LENGTH)),
            Ok(())
        );
        assert_eq!(
            validate_login_password(&"x".repeat(MAX_PASSWORD_LENGTH + 1)),
            Err(ValidationError::PasswordTooLong)
        );
    }

    #[test]
    fn login_password_length_counts_unicode_scalar_values_not_bytes() {
        // 128 multibyte scalar values exceed 128 bytes but are within the
        // character limit; 129 scalar values are rejected.
        let max_multibyte = "é".repeat(MAX_PASSWORD_LENGTH);
        assert!(max_multibyte.len() > MAX_PASSWORD_LENGTH);
        assert_eq!(validate_login_password(&max_multibyte), Ok(()));

        let over_multibyte = "é".repeat(MAX_PASSWORD_LENGTH + 1);
        assert_eq!(
            validate_login_password(&over_multibyte),
            Err(ValidationError::PasswordTooLong)
        );
    }

    #[test]
    fn task_list_query_defaults_are_applied() {
        let query = validate_task_list_query(&ListTasksQuery::default()).unwrap();

        assert_eq!(
            query,
            ValidatedTaskListQuery {
                page: 1,
                per_page: 10,
                offset: 0,
                status: None,
                search: None,
                sort_by: TaskSortField::CreatedAt,
                sort_order: TaskSortOrder::Desc,
                due_date_from: None,
                due_date_to_exclusive: None,
            }
        );
    }

    #[test]
    fn task_list_query_parses_custom_pagination() {
        let raw = ListTasksQuery {
            page: Some("3".to_string()),
            per_page: Some(" 25 ".to_string()),
            ..ListTasksQuery::default()
        };
        let query = validate_task_list_query(&raw).unwrap();

        assert_eq!(query.page, 3);
        assert_eq!(query.per_page, 25);
        assert_eq!(query.offset, 50);

        let max_raw = ListTasksQuery {
            per_page: Some("100".to_string()),
            ..ListTasksQuery::default()
        };
        assert_eq!(validate_task_list_query(&max_raw).unwrap().per_page, 100);
    }

    #[test]
    fn task_list_query_rejects_invalid_and_oversized_pagination() {
        for invalid_page in ["0", "-1", "abc", "1.5", "", " 0 "] {
            let raw = ListTasksQuery {
                page: Some(invalid_page.to_string()),
                ..ListTasksQuery::default()
            };
            assert_eq!(
                validate_task_list_query(&raw),
                Err(ValidationError::InvalidPage),
                "page {invalid_page:?}"
            );
        }

        for invalid_per_page in ["0", "-5", "abc", "1.5", ""] {
            let raw = ListTasksQuery {
                per_page: Some(invalid_per_page.to_string()),
                ..ListTasksQuery::default()
            };
            assert_eq!(
                validate_task_list_query(&raw),
                Err(ValidationError::InvalidPerPage),
                "per_page {invalid_per_page:?}"
            );
        }

        let above_max = ListTasksQuery {
            per_page: Some("101".to_string()),
            ..ListTasksQuery::default()
        };
        assert_eq!(
            validate_task_list_query(&above_max),
            Err(ValidationError::PerPageTooLarge)
        );

        for huge_page in [
            "922337203685477582",
            "18446744073709551615",
            "999999999999999999999999",
        ] {
            let raw = ListTasksQuery {
                page: Some(huge_page.to_string()),
                per_page: Some("10".to_string()),
                ..ListTasksQuery::default()
            };
            let result = validate_task_list_query(&raw);
            assert!(
                matches!(
                    result,
                    Err(ValidationError::PageTooLarge | ValidationError::InvalidPage)
                ),
                "huge page {huge_page:?} should be rejected, got {result:?}"
            );
        }
    }

    #[test]
    fn task_list_query_validates_status_and_search() {
        for (raw, expected) in [
            ("pending", TaskStatus::Pending),
            ("in_progress", TaskStatus::InProgress),
            ("completed", TaskStatus::Completed),
        ] {
            let query = validate_task_list_query(&ListTasksQuery {
                status: Some(raw.to_string()),
                ..ListTasksQuery::default()
            })
            .unwrap();
            assert_eq!(query.status, Some(expected));
        }

        for invalid in ["", "archived", "PENDING", "done"] {
            let raw = ListTasksQuery {
                status: Some(invalid.to_string()),
                ..ListTasksQuery::default()
            };
            assert_eq!(
                validate_task_list_query(&raw),
                Err(ValidationError::InvalidStatusFilter),
                "status {invalid:?}"
            );
        }

        let trimmed = validate_task_list_query(&ListTasksQuery {
            search: Some("  Write report  ".to_string()),
            ..ListTasksQuery::default()
        })
        .unwrap();
        assert_eq!(trimmed.search.as_deref(), Some("Write report"));

        for blank in ["", "   ", "\t\n"] {
            let query = validate_task_list_query(&ListTasksQuery {
                search: Some(blank.to_string()),
                ..ListTasksQuery::default()
            })
            .unwrap();
            assert_eq!(query.search, None, "search {blank:?} should be ignored");
        }
    }

    #[test]
    fn task_list_query_validates_sorting_allowlist() {
        for (raw, expected) in [
            ("created_at", TaskSortField::CreatedAt),
            ("updated_at", TaskSortField::UpdatedAt),
            ("due_date", TaskSortField::DueDate),
            ("title", TaskSortField::Title),
        ] {
            let query = validate_task_list_query(&ListTasksQuery {
                sort_by: Some(raw.to_string()),
                ..ListTasksQuery::default()
            })
            .unwrap();
            assert_eq!(query.sort_by, expected);
        }

        for invalid in ["", "name", "created_at; DROP TABLE tasks", "id"] {
            let raw = ListTasksQuery {
                sort_by: Some(invalid.to_string()),
                ..ListTasksQuery::default()
            };
            assert_eq!(
                validate_task_list_query(&raw),
                Err(ValidationError::InvalidSortBy),
                "sort_by {invalid:?}"
            );
        }

        let asc = validate_task_list_query(&ListTasksQuery {
            sort_order: Some("asc".to_string()),
            ..ListTasksQuery::default()
        })
        .unwrap();
        assert_eq!(asc.sort_order, TaskSortOrder::Asc);

        let desc = validate_task_list_query(&ListTasksQuery {
            sort_order: Some("desc".to_string()),
            ..ListTasksQuery::default()
        })
        .unwrap();
        assert_eq!(desc.sort_order, TaskSortOrder::Desc);

        for invalid in ["", "ascending", "ASC", "desc; DROP TABLE tasks"] {
            let raw = ListTasksQuery {
                sort_order: Some(invalid.to_string()),
                ..ListTasksQuery::default()
            };
            assert_eq!(
                validate_task_list_query(&raw),
                Err(ValidationError::InvalidSortOrder),
                "sort_order {invalid:?}"
            );
        }

        assert_eq!(TaskSortField::CreatedAt.as_sql(), "created_at");
        assert_eq!(TaskSortField::UpdatedAt.as_sql(), "updated_at");
        assert_eq!(TaskSortField::DueDate.as_sql(), "due_date");
        assert_eq!(TaskSortField::Title.as_sql(), "title");
        assert_eq!(TaskSortOrder::Asc.as_sql(), "ASC");
        assert_eq!(TaskSortOrder::Desc.as_sql(), "DESC");
    }

    #[test]
    fn task_list_query_validates_due_date_range() {
        let query = validate_task_list_query(&ListTasksQuery {
            due_date_from: Some("2030-01-15".to_string()),
            due_date_to: Some("2030-01-20".to_string()),
            ..ListTasksQuery::default()
        })
        .unwrap();
        assert_eq!(
            query.due_date_from,
            Some("2030-01-15T00:00:00Z".parse().unwrap())
        );
        assert_eq!(
            query.due_date_to_exclusive,
            Some("2030-01-21T00:00:00Z".parse().unwrap())
        );

        let same_day = validate_task_list_query(&ListTasksQuery {
            due_date_from: Some("2030-01-15".to_string()),
            due_date_to: Some("2030-01-15".to_string()),
            ..ListTasksQuery::default()
        });
        assert!(same_day.is_ok());

        for invalid in [
            "2030-1-5",
            "2030-01-5",
            "2030-02-30",
            "2030-13-01",
            "01-01-2030",
            "not-a-date",
            "",
        ] {
            let from_raw = ListTasksQuery {
                due_date_from: Some(invalid.to_string()),
                ..ListTasksQuery::default()
            };
            assert_eq!(
                validate_task_list_query(&from_raw),
                Err(ValidationError::InvalidDueDateFrom),
                "due_date_from {invalid:?}"
            );
            let to_raw = ListTasksQuery {
                due_date_to: Some(invalid.to_string()),
                ..ListTasksQuery::default()
            };
            assert_eq!(
                validate_task_list_query(&to_raw),
                Err(ValidationError::InvalidDueDateTo),
                "due_date_to {invalid:?}"
            );
        }

        let reversed = ListTasksQuery {
            due_date_from: Some("2030-01-20".to_string()),
            due_date_to: Some("2030-01-15".to_string()),
            ..ListTasksQuery::default()
        };
        assert_eq!(
            validate_task_list_query(&reversed),
            Err(ValidationError::InvalidDueDateRange)
        );
    }
}
