//! The one place a Snowflake account name becomes an address.

use kyomi_connect_protocol::Error;

use crate::net_policy::NetworkPolicy;

/// The account's origin, `https://{account}.snowflakecomputing.com`.
///
/// # Errors
///
/// Refuses a name that is not made of letters, digits, `-`, `_` and `.`, or
/// that has an empty part between dots.
pub fn snowflake_account_url(account: &str) -> kyomi_connect_protocol::Result<String> {
    let valid = account.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !valid {
        return Err(Error::Provider(
            "The Snowflake account name is not valid. Use only letters, digits, \"-\", \"_\" \
             and \".\", for example myorg-myaccount."
                .into(),
        ));
    }
    Ok(format!("https://{account}.snowflakecomputing.com"))
}

/// The client every request to a Snowflake account's host is made with.
pub(crate) async fn snowflake_http_client(
    network: &NetworkPolicy,
    account_url: &str,
) -> kyomi_connect_protocol::Result<reqwest::Client> {
    network
        .pin_http_url(
            crate::http_client_builder().redirect(reqwest::redirect::Policy::none()),
            account_url,
        )
        .await?
        .build()
        .map_err(|e| Error::Internal(format!("Failed to build HTTP client: {}", e.without_url())))
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[test]
    fn the_forms_snowflake_uses_are_accepted() {
        for account in [
            "myorg-myaccount",
            "my_org-my_account",
            "xy12345",
            "xy12345.us-east-1.aws",
            "xy12345.us-east-1.privatelink",
            "myorg-myaccount.privatelink",
        ] {
            assert_eq!(
                snowflake_account_url(account).unwrap(),
                format!("https://{account}.snowflakecomputing.com")
            );
        }
    }

    #[test]
    fn any_other_name_is_refused() {
        for account in [
            "", ".", "a.", ".a", "a..b", "a/b", "a#b", "a?b", "a@b", "a:443", "a b", " a", "a\n",
            "a%2e", "a\\b", "café",
        ] {
            let error = snowflake_account_url(account).expect_err(account);
            assert!(
                error.to_string().contains("account name is not valid"),
                "{account:?}: {error}"
            );
        }
    }

    #[tokio::test]
    async fn the_account_client_keeps_a_request_on_the_account() {
        let elsewhere = MockServer::start().await;
        let account = MockServer::start().await;
        Mock::given(any())
            .respond_with(
                ResponseTemplate::new(307).insert_header("location", elsewhere.uri().as_str()),
            )
            .mount(&account)
            .await;

        let client = snowflake_http_client(&NetworkPolicy::unrestricted(), &account.uri())
            .await
            .unwrap();
        let response = client
            .post(account.uri())
            .bearer_auth("fixture")
            .body("fixture")
            .send()
            .await
            .unwrap();

        assert_eq!(response.status(), 307);
        assert!(elsewhere.received_requests().await.unwrap().is_empty());
    }
}
