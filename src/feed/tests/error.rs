use crate::feed::FeedError;

#[test]
fn display_errors_are_readable() {
    let error = FeedError::TooLarge { limit: 10 };
    assert!(error.to_string().contains("10"));
    let error = FeedError::InvalidUrl("ftp://example.com".to_string());
    assert!(error.to_string().contains("ftp://example.com"));
}
