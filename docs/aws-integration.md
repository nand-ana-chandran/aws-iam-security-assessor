# AWS IAM authorization-details integration

`get_authorization_details(iam_client)` consumes a boto3-compatible client and paginates IAM `GetAccountAuthorizationDetails` results for users, groups, roles, customer-managed policies, and AWS-managed policies. Only attached managed policies are retained. AWS-managed policies include the default version by default; pass `include_non_default_policy_versions=True` to retain all returned versions. `validate_authorization_details` and `write_authorization_details` support offline local account-data workflows.

`create_iam_client(profile, region)` imports boto3 only when called and creates an IAM client; it does not itself invoke an AWS API. Boto3 and botocore are optional dependencies required only for live collection. The collector requires read-only IAM permission `iam:GetAccountAuthorizationDetails`; tests use an injected fake client and do not access any AWS account. Live collection requires explicitly invoking the `download` command.

`create_assumed_role_iam_client` uses the selected source profile to request temporary credentials through STS `AssumeRole`, then creates an IAM client for that target account. `scan-multi-account` applies this once per configured alias and writes local reports. The adapter does not enumerate source profiles, upload reports to S3, or run automatically in offline scans. Tests inject fake clients.

Tests verify the required filter requests in order, pagination, attachment filtering, AWS-managed default-version selection, customer-managed version retention, and local temporary JSON workflows. They do not call AWS, LocalStack, or any network service.
