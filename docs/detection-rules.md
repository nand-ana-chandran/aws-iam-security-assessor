# Detection rules and limitations

## Detection model

- Action patterns expand using the pinned Policy Sentry IAM action database. AWS access levels and resource ARN support are reported as metadata; the assessor classifies security impact independently.
- Sensitive-read and credential-returning findings use finite action catalogs. Privilege-escalation findings use reviewed action-combination signatures. A catalog match indicates a permission to review, not proof that an exploit or data access is possible.
- The impact catalog separates `DataModification`, `InfrastructureModification`, `ResourceExposure`, `TaggingModification`, and `NetworkExposure`. It retains existing categories such as `DataExfiltration`, `CredentialsExposure`, `PrivilegeEscalation`, and `ServiceWildcard`. Categories may overlap when an action has distinct impacts.
- Reports count category matches separately from unique IAM actions. An action can count once in multiple categories.

## Reviewed S3 classifications

- S3 object writes such as `PutObject`, `DeleteObject`, `RestoreObject`, `AbortMultipartUpload`, and `ReplicateObject` are classified as `DataModification`.
- Access Grants removal operations (`DeleteAccessGrant`, `DeleteAccessGrantsInstance`, `DeleteAccessGrantsLocation`, and `DeleteAccessGrantsInstanceResourcePolicy`) are `InfrastructureModification`: they revoke access or remove configuration rather than grant access.
- Deleting a bucket or access-point policy is `ResourceExposure` because the analyzer cannot inspect the policy being removed. Removing an Allow can revoke access; removing a Deny can broaden it. This is a policy-boundary warning, not a claim that every deletion exposes data.
- Policy writes such as `PutBucketPolicy`, access-point policy writes, and `PutAccessGrantsInstanceResourcePolicy` can add or replace permissions and remain `ResourceExposure`.
- `PutBucketAcl` and `PutObjectAcl` are `ResourceExposure` because ACL values can grant public or cross-account access. The actual effect depends on the ACL request and whether ACLs are enabled.
- `PutBucketOwnershipControls` is `ResourceExposure` because it changes object ownership and whether ACLs are honored. `PutObjectLegalHold` and `PutObjectRetention` are `DataModification`; `BypassGovernanceRetention` changes object retention protections; `ObjectOwnerOverrideToBucketOwner` affects ownership during replication.
- `AssociateAccessGrantsIdentityCenter` is `InfrastructureModification`; the association alone does not create an object-level grant.
- `ec2:AuthorizeSecurityGroupIngress` is `NetworkExposure`, with remediation focused on limiting security groups, ports, protocols, and peer ranges.

For action details, resource types, access levels, and condition keys, see the [AWS S3 Service Authorization Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html), [S3 ACL guidance](https://docs.aws.amazon.com/AmazonS3/latest/userguide/managing-acls.html), and [S3 Object Ownership](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketOwnershipControls.html). The metadata adapter includes a reviewed two-label access-level mapping for 14 S3 actions. Access-level labels do not determine security categories.

## Conditions, resources, and Deny statements

- The parser checks the basic condition object structure and retains it. It does not evaluate operators, keys, values, policy variables, missing-key behavior, or request context. Findings from conditioned statements are retained and marked conditional.
- A Deny suppresses an Allow-derived action only when the action, resource scope, and condition mapping match under the detector’s supported exact-scope rules. Other same-action Allow/Deny overlaps remain findings marked indeterminate.
- `Resource: "*"` is treated as fully unrestricted. Wildcard ARNs are evaluated separately as broad or scoped resource patterns; a wildcard inside a named bucket or other fixed resource scope is not automatically equivalent to `"*"`.
- `NotAction` is expanded using the action database. Some less common IAM constructs, including `NotResource`, are reported as unsupported or incomplete.

## Limitations

The rules are finite and can miss unlisted actions. Resource policies, ACL values, live resource configuration, permissions boundaries, organization controls, session policies, and trust with surrounding identity policies are not evaluated together as a complete authorization result. This application is not a complete AWS IAM effective-permissions evaluator, and an empty report is not proof that a policy is safe.
