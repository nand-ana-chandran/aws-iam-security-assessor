"""Analyze parsed IAM policies with bundled action metadata and risk catalogs."""

from __future__ import annotations

from dataclasses import dataclass
from collections import defaultdict
from typing import Mapping
from src.action_metadata import (
    actions_matching_resources,
    all_actions_lowercase,
    all_service_prefixes,
    expand_actions,
    split_restrictable_actions,
)
from src.parser import Policy, Statement


DATA_EXFILTRATION_ACTIONS = frozenset(
    {
        "s3:getobject",
        "ssm:getparameter",
        "ssm:getparameters",
        "ssm:getparametersbypath",
        "secretsmanager:getsecretvalue",
    }
)

# Security-impact catalogs are intentionally separate from AWS access levels.
# These entries describe data-plane mutations whose effects are not cloud
# infrastructure changes, even though IAM labels them Write.
DATA_MODIFICATION_ACTIONS = frozenset(
    {
        "s3:putobject", "s3:deleteobject", "s3:deleteobjectversion", "s3:restoreobject",
        "s3:abortmultipartupload", "s3:replicateobject", "s3:copyobject", "s3:createmultipartupload",
        "s3:putobjectretention", "s3:putobjectlegalhold",
        "s3:bypassgovernanceretention", "s3:objectowneroverridetobucketowner",
        "ecr:initiatelayerupload", "ecr:uploadlayerpart", "ecr:completelayerupload", "ecr:putimage",
        "dynamodb:putitem", "dynamodb:updateitem", "dynamodb:deleteitem", "dynamodb:batchwriteitem",
        "sqs:sendmessage", "sqs:deletemessage", "sqs:changemessagevisibility",
        "logs:putlogevents", "kinesis:putrecord", "kinesis:putrecords",
    }
)

RESOURCE_EXPOSURE_ACTIONS = frozenset(
    {
        "s3:putbucketpolicy", "s3:deletebucketpolicy", "s3:putbucketacl",
        "s3:putbucketpublicaccessblock", "s3:deletepublicaccessblock",
        "s3:putbucketownershipcontrols", "s3:deletebucketownershipcontrols",
        "s3:putaccesspointpolicy", "s3:deleteaccesspointpolicy",
        "s3:putobjectacl", "s3:putaccessgrantsinstanceresourcepolicy",
        "s3:putaccesspointpolicyforobjectlambda", "s3:deleteaccesspointpolicyforobjectlambda",
        "iam:updateassumerolepolicy", "iam:attachuserpolicy", "iam:attachgrouppolicy",
        "iam:attachrolepolicy", "iam:putuserpolicy", "iam:putgrouppolicy", "iam:putrolepolicy",
        "iam:createpolicyversion", "iam:setdefaultpolicyversion",
        "iam:passrole",
    }
)

# These S3 Access Grants operations remove grants or configuration. They can
# disrupt access, but do not themselves grant or broaden access. Keep them out
# of the generic grant/policy-name ResourceExposure heuristic.
ACCESS_GRANT_REMOVAL_ACTIONS = frozenset(
    {
        "s3:deleteaccessgrant",
        "s3:deleteaccessgrantsinstance",
        "s3:deleteaccessgrantslocation",
        "s3:deleteaccessgrantsinstanceresourcepolicy",
    }
)

NETWORK_EXPOSURE_ACTIONS = frozenset(
    {
        "ec2:authorizesecuritygroupingress", "ec2:authorizesecuritygroupegress",
        "ec2:revokesecuritygroupingress", "ec2:revokesecuritygroupegress",
        "ec2:modifysecuritygroup-rules", "ec2:createsecuritygrouprule",
        "ec2:createsecuritygroup", "ec2:createnetworkaclentry", "ec2:deletenetworkaclentry",
    }
)

_CONTROL_PLANE_VERBS = (
    "create", "delete", "update", "modify", "put", "attach", "detach", "set",
    "enable", "disable", "start", "stop", "run", "terminate", "register",
    "deregister", "associate", "disassociate", "authorize", "revoke", "allocate",
    "release", "replace", "launch", "accept", "reject", "approve", "apply", "execute",
)


def _impact_categories(action: str) -> set[str]:
    """Map an action to reviewed security impacts, independently of AWS access level."""
    normalized = action.casefold()
    service, _, name = normalized.partition(":")
    categories: set[str] = set()
    if normalized in DATA_MODIFICATION_ACTIONS:
        categories.add("DataModification")
    if normalized in RESOURCE_EXPOSURE_ACTIONS or (normalized not in ACCESS_GRANT_REMOVAL_ACTIONS and (
        name.startswith(("attach", "detach", "put", "create", "delete", "update", "set", "add", "remove"))
        and ("policy" in name or "permissionsboundary" in name or "permission" in name or "grant" in name)
    )) or (
        name.startswith(("put", "delete", "update"))
        and any(term in name for term in ("acl", "publicaccess", "abac"))
    ) or (
        service == "iam" and name in {"addusertogroup", "removeuserfromgroup"}
    ) or (
        service == "kms" and name in {"creategrant", "retiregrant", "revokegrant"}
    ):
        categories.add("ResourceExposure")
    if normalized in NETWORK_EXPOSURE_ACTIONS:
        categories.add("NetworkExposure")
    if name.startswith(("tag", "untag", "createtag", "deletetag", "addtag", "removetag")) or (
        name.startswith(("put", "delete")) and "tagging" in name
    ):
        categories.add("TaggingModification")
    if (
        name.startswith(_CONTROL_PLANE_VERBS)
        and normalized not in DATA_MODIFICATION_ACTIONS
        and "DataModification" not in categories
        and "ResourceExposure" not in categories
        and "TaggingModification" not in categories
        and "NetworkExposure" not in categories
        and normalized not in CREDENTIALS_EXPOSURE_ACTIONS
    ):
        categories.add("InfrastructureModification")
    return categories

# Known API calls that return credentials or credential-like tokens. Kept as
# action names, rather than service-level guesses, to avoid flagging all reads.
CREDENTIALS_EXPOSURE_ACTIONS = frozenset(
    {
        "airflow:createclitoken", "airflow:createweblogintoken", "appsync:createapikey",
        "chime:createapikey", "cloud9:createenvironmenttoken", "codeartifact:getauthorizationtoken",
        "codepipeline:pollforjobs", "cognito-identity:getopenidtoken",
        "cognito-identity:getopenidtokenfordeveloperidentity", "cognito-identity:getcredentialsforidentity",
        "cognito-idp:getsigningcertificate", "connect:getfederationtoken", "connect:getfederationtokens",
        "ec2:getpassworddata", "ecr:getauthorizationtoken", "ecr-public:getauthorizationtoken",
        "emr-containers:getmanagedendpointsessioncredentials", "finspace-api:getprogrammaticaccesscredentials",
        "gamelift:requestuploadcredentials", "gamelift:getinstanceaccess", "gamelist:getcomputeaccess",
        "gamelist:getcomputeauthtoken", "grafana:createworkspaceapikey", "iam:createaccesskey",
        "iam:createloginprofile", "iam:createservicespecificcredential", "iam:resetservicespecificcredential",
        "iam:updateaccesskey", "license-manager:getaccesstoken", "lightsail:getinstanceaccessdetails",
        "lightsail:downloaddefaultkeypair", "lightsail:createbucketaccesskey",
        "lightsail:getrelationaldatabasemasteruserpassword", "mediapackage:rotatechannelcredentials",
        "mediapackage:rotateingestendpointcredentials", "rds-db:connect", "redshift:getclustercredentials",
        "redshift:getclustercredentialswithiam", "redshift-serverless:getcredentials", "sso:getrolecredentials",
        "sts:assumerole", "sts:assumerolewithsaml", "sts:assumerolewithwebidentity",
        "sts:getfederationtoken", "sts:getsessiontoken",
    }
)

DEFAULT_ACTIONS_TO_INCLUDE = (
    "s3:GetObject",
    "ssm:GetParameter",
    "ssm:GetParameters",
    "ssm:GetParametersByPath",
    "secretsmanager:GetSecretValue",
    "rds:CopyDBSnapshot",
    "rds:CreateDBSnapshot",
)

# Action-combination signatures are kept as data so the match logic stays small
# and auditable.
PRIVILEGE_ESCALATION_PATHS: dict[str, frozenset[str]] = {
    "CreateAccessKey": frozenset({"iam:createaccesskey"}),
    "CreateLoginProfile": frozenset({"iam:createloginprofile"}),
    "UpdateLoginProfile": frozenset({"iam:updateloginprofile"}),
    "AddUserToGroup": frozenset({"iam:addusertogroup"}),
    "CreateNewPolicyVersion": frozenset({"iam:createpolicyversion"}),
    "SetExistingDefaultPolicyVersion": frozenset({"iam:setdefaultpolicyversion"}),
    "AttachUserPolicy": frozenset({"iam:attachuserpolicy"}),
    "AttachGroupPolicy": frozenset({"iam:attachgrouppolicy"}),
    "AttachRolePolicy": frozenset({"iam:attachrolepolicy"}),
    "PutUserPolicy": frozenset({"iam:putuserpolicy"}),
    "PutGroupPolicy": frozenset({"iam:putgrouppolicy"}),
    "PutRolePolicy": frozenset({"iam:putrolepolicy"}),
    "UpdateRolePolicyToAssumeIt": frozenset({"iam:updateassumerolepolicy"}),
    "CreateEC2WithExistingIP": frozenset({"iam:passrole", "ec2:runinstances"}),
    "PassExistingRoleToNewLambdaThenInvoke": frozenset(
        {"iam:passrole", "lambda:createfunction", "lambda:invokefunction"}
    ),
    "PassExistingRoleToNewLambdaThenTriggerWithNewDynamo": frozenset(
        {
            "iam:passrole",
            "lambda:createfunction",
            "lambda:createeventsourcemapping",
            "dynamodb:createtable",
            "dynamodb:putitem",
        }
    ),
    "PassExistingRoleToNewLambdaThenTriggerWithExistingDynamo": frozenset(
        {"iam:passrole", "lambda:createfunction", "lambda:createeventsourcemapping"}
    ),
    "PassExistingRoleToNewGlueDevEndpoint": frozenset({"iam:passrole", "glue:createdevendpoint"}),
    "PassExistingRoleToCloudFormation": frozenset({"iam:passrole", "cloudformation:createstack"}),
    "PassExistingRoleToNewDataPipeline": frozenset({"iam:passrole", "datapipeline:createpipeline"}),
    "UpdateExistingGlueDevEndpoint": frozenset({"glue:updatedevendpoint"}),
    "EditExistingLambdaFunctionWithRole": frozenset({"lambda:updatefunctioncode"}),
    "AccessExistingBedrockCodeInterpreterSession": frozenset(
        {"bedrock-agentcore:startcodeinterpretersession", "bedrock-agentcore:invokecodeinterpreter"}
    ),
    "ExecuteCloudFormationChangeSet": frozenset(
        {"cloudformation:createchangeset", "cloudformation:executechangeset"}
    ),
    "ModifyEC2InstanceUserDataThenRestart": frozenset(
        {"ec2:modifyinstanceattribute", "ec2:stopinstances", "ec2:startinstances"}
    ),
    "ModifyExistingEC2LaunchTemplate": frozenset(
        {"ec2:createlaunchtemplateversion", "ec2:modifylaunchtemplate"}
    ),
    "EC2InstanceConnectSendSSHPublicKey": frozenset(
        {"ec2-instance-connect:sendsshpublickey", "ec2:describeinstances"}
    ),
    "ECSExecuteCommandOnRunningTask": frozenset({"ecs:executecommand", "ecs:describetasks"}),
    "UpdateAndInvokeLambdaFunction": frozenset({"lambda:updatefunctioncode", "lambda:invokefunction"}),
    "UpdateLambdaFunctionAndAddPermission": frozenset({"lambda:updatefunctioncode", "lambda:addpermission"}),
    "CreatePresignedSageMakerNotebookUrl": frozenset({"sagemaker:createpresignednotebookinstanceurl"}),
    "UpdateSageMakerNotebookLifecycleConfig": frozenset(
        {
            "sagemaker:createnotebookinstancelifecycleconfig",
            "sagemaker:stopnotebookinstance",
            "sagemaker:updatenotebookinstance",
            "sagemaker:startnotebookinstance",
        }
    ),
    "PassExistingRoleToNewAppRunnerService": frozenset({"iam:passrole", "apprunner:createservice"}),
    "PassExistingRoleToNewBedrockCodeInterpreter": frozenset(
        {
            "iam:passrole",
            "bedrock-agentcore:createcodeinterpreter",
            "bedrock-agentcore:startcodeinterpretersession",
            "bedrock-agentcore:invokecodeinterpreter",
        }
    ),
    "PassExistingRoleToNewCloudFormationStackSet": frozenset(
        {"iam:passrole", "cloudformation:createstackset", "cloudformation:createstackinstances"}
    ),
    "PassRoleToUpdateCloudFormationStackSet": frozenset({"iam:passrole", "cloudformation:updatestackset"}),
    "PassExistingRoleToNewCodeBuildProjectThenBuild": frozenset(
        {"iam:passrole", "codebuild:createproject", "codebuild:startbuild"}
    ),
    "PassExistingRoleToNewCodeBuildProjectThenBuildBatch": frozenset(
        {"iam:passrole", "codebuild:createproject", "codebuild:startbuildbatch"}
    ),
    "PassExistingRoleToNewEC2SpotInstance": frozenset({"iam:passrole", "ec2:requestspotinstances"}),
    "PassExistingRoleToNewECSClusterServiceTask": frozenset(
        {"iam:passrole", "ecs:createcluster", "ecs:registertaskdefinition", "ecs:createservice"}
    ),
    "PassExistingRoleToNewECSClusterRunTask": frozenset(
        {"iam:passrole", "ecs:createcluster", "ecs:registertaskdefinition", "ecs:runtask"}
    ),
    "PassExistingRoleToNewECSService": frozenset(
        {"iam:passrole", "ecs:registertaskdefinition", "ecs:createservice"}
    ),
    "PassExistingRoleToNewECSTaskViaRunTask": frozenset(
        {"iam:passrole", "ecs:registertaskdefinition", "ecs:runtask"}
    ),
    "PassExistingRoleToNewECSTaskViaStartTask": frozenset(
        {"iam:passrole", "ecs:registertaskdefinition", "ecs:starttask"}
    ),
    "PassExistingRoleToNewGlueJobThenRun": frozenset({"iam:passrole", "glue:createjob", "glue:startjobrun"}),
    "PassExistingRoleToNewGlueJobViaTrigger": frozenset({"iam:passrole", "glue:createjob", "glue:createtrigger"}),
    "PassExistingRoleToUpdatedGlueJobThenRun": frozenset({"iam:passrole", "glue:updatejob", "glue:startjobrun"}),
    "PassExistingRoleToUpdatedGlueJobViaTrigger": frozenset({"iam:passrole", "glue:updatejob", "glue:createtrigger"}),
    "PassExistingRoleToNewLambdaThenAddPermission": frozenset(
        {"iam:passrole", "lambda:createfunction", "lambda:addpermission"}
    ),
    "PassExistingRoleToNewSageMakerNotebookInstance": frozenset(
        {"iam:passrole", "sagemaker:createnotebookinstance"}
    ),
    "PassExistingRoleToNewSageMakerTrainingJob": frozenset({"iam:passrole", "sagemaker:createtrainingjob"}),
    "PassExistingRoleToNewSageMakerProcessingJob": frozenset({"iam:passrole", "sagemaker:createprocessingjob"}),
    "CreateAndRotateAccessKey": frozenset({"iam:createaccesskey", "iam:deleteaccesskey"}),
    "AttachUserPolicyThenCreateAccessKey": frozenset({"iam:attachuserpolicy", "iam:createaccesskey"}),
    "CreatePolicyVersionThenAssumeRole": frozenset({"iam:createpolicyversion", "sts:assumerole"}),
    "PutUserPolicyThenCreateAccessKey": frozenset({"iam:putuserpolicy", "iam:createaccesskey"}),
    "AttachRolePolicyThenUpdateAssumeRolePolicy": frozenset(
        {"iam:attachrolepolicy", "iam:updateassumerolepolicy"}
    ),
    "CreatePolicyVersionThenUpdateAssumeRolePolicy": frozenset(
        {"iam:createpolicyversion", "iam:updateassumerolepolicy"}
    ),
    "PutRolePolicyThenUpdateAssumeRolePolicy": frozenset(
        {"iam:putrolepolicy", "iam:updateassumerolepolicy"}
    ),
}


@dataclass(frozen=True)
class DetectionResult:
    """Risk categories and analysis caveats for one policy."""

    findings: dict[str, tuple[str, ...]]
    privilege_escalation_paths: tuple[str, ...]
    service_wildcards: tuple[str, ...]
    not_action_statements: tuple[int, ...]
    not_resource_statements: tuple[int, ...] = ()
    analysis_notes: tuple[str, ...] = ()
    finding_statement_indexes: dict[str, dict[str, tuple[int, ...]]] | None = None


def detect(
    policy: Policy,
    *,
    include_conditional: bool = False,
    include_resource_constrained: bool = False,
    include_actions: tuple[str, ...] = DEFAULT_ACTIONS_TO_INCLUDE,
) -> DetectionResult:
    """Analyze expanded permissions using Policy Sentry's IAM metadata.

    Results are catalog-based indicators, not effective-permission decisions.
    Deny statements suppress an Allow only when their action, resources, and
    conditions exactly match; all other overlaps are reported as indeterminate.
    """
    unrestricted_actions: set[str] = set()
    unrestrictable_actions: set[str] = set()
    deny_statements: list[tuple[set[str], tuple[str, ...], Mapping | None]] = []
    allow_sources: dict[str, list[tuple[int, Statement]]] = {}
    sensitive_source_indexes: dict[str, set[int]] = defaultdict(set)
    impact_source_indexes: dict[str, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
    service_source_indexes: dict[str, set[int]] = defaultdict(set)
    impact_actions: dict[str, set[str]] = {
        "DataModification": set(),
        "InfrastructureModification": set(),
        "ResourceExposure": set(),
        "TaggingModification": set(),
        "NetworkExposure": set(),
    }
    service_wildcards: set[str] = set()
    not_action_indexes: list[int] = []
    not_resource_indexes: list[int] = []
    analysis_notes: set[str] = set()
    included_actions = {action.casefold() for action in include_actions}
    for index, statement in enumerate(policy.statements):
        if statement.not_resources and statement.effect == "Allow":
            not_resource_indexes.append(index)
        if statement.actions:
            expanded = expand_actions(statement.actions)
        elif statement.not_actions:
            not_action_indexes.append(index)
            if statement.effect == "Deny":
                analysis_notes.add(
                    f"[UNSUPPORTED] Statement[{index}] uses Deny with NotAction; complement semantics are not evaluated."
                )
            expanded = _expand_not_actions(statement.not_actions, statement.effect, statement.resources)
        else:
            expanded = ()

        restrictable, wildcard_only = split_restrictable_actions(expanded)
        normalized_restrictable = {action.casefold() for action in restrictable}
        normalized_wildcard_only = {action.casefold() for action in wildcard_only}
        normalized_expanded = {action.casefold() for action in expanded}
        if statement.has_condition:
            analysis_notes.add(
                f"[CONDITIONAL] Statement[{index}] has a structurally valid Condition; its security effect was not evaluated."
            )
        if statement.effect == "Deny":
            deny_statements.append((normalized_expanded, statement.resources, statement.condition))
            continue
        if statement.effect != "Allow":
            continue

        for action in normalized_expanded:
            allow_sources.setdefault(action, []).append((index, statement))
        if statement.has_condition:
            analysis_notes.add(
                f"[CONDITIONAL] Statement[{index}] is an Allow with a Condition; its security effect was not evaluated, so matching findings were retained."
            )
        if statement.has_wildcard_arn:
            analysis_notes.add(
                f"Statement[{index}] has {statement.resource_wildcard_scope} wildcard ARN scope; it is not equivalent to Resource: '*'."
            )

        if "s3:bypassgovernanceretention" in normalized_expanded:
            analysis_notes.add(
                "[ACTION_CONTEXT:DataModification] s3:bypassgovernanceretention can bypass S3 Object Lock governance-mode retention; it is classified as a data-governance impact, not a policy-exposure finding."
            )
        if "s3:objectowneroverridetobucketowner" in normalized_expanded:
            analysis_notes.add(
                "[ACTION_CONTEXT:DataModification] s3:objectowneroverridetobucketowner can override object ownership during replication; it is classified as an object-ownership impact, not an infrastructure or public-access change."
            )
        if "s3:putobjectlegalhold" in normalized_expanded:
            analysis_notes.add(
                "[ACTION_CONTEXT:DataModification] s3:putobjectlegalhold can turn an object's legal hold ON or OFF, changing its deletion protection; it does not modify object contents."
            )
        if "s3:putobjectretention" in normalized_expanded:
            analysis_notes.add(
                "[ACTION_CONTEXT:DataModification] s3:putobjectretention sets or changes an object's retention configuration. Bypassing governance-mode retention separately requires s3:BypassGovernanceRetention; this finding does not imply that compliance-mode retention can be bypassed."
            )
        if "s3:putbucketownershipcontrols" in normalized_expanded:
            analysis_notes.add(
                "[ACTION_CONTEXT:ResourceExposure] s3:putbucketownershipcontrols changes S3 Object Ownership settings, which determine object ownership behavior and whether ACLs are honored; review cross-account ownership and ACL dependencies."
            )
        if "s3:associateaccessgrantsidentitycenter" in normalized_expanded:
            analysis_notes.add(
                "[ACTION_CONTEXT:InfrastructureModification] s3:associateaccessgrantsidentitycenter links an S3 Access Grants instance to IAM Identity Center so corporate-directory users and groups can be referenced by grants; the association alone does not create an object-level grant."
            )
        action_contexts = {
            "s3:deleteaccessgrant": ("InfrastructureModification", "deletes a grant and revokes the grantee's access to its scoped S3 data."),
            "s3:deleteaccessgrantsinstance": ("InfrastructureModification", "removes an Access Grants instance after its grants, locations, and Identity Center association are removed; this is configuration removal, not an access grant."),
            "s3:deleteaccessgrantslocation": ("InfrastructureModification", "deregisters an Access Grants location and can disrupt dependent access workflows; it does not grant access."),
            "s3:deleteaccessgrantsinstanceresourcepolicy": ("InfrastructureModification", "removes cross-account permissions to the Access Grants instance."),
            "s3:deleteaccesspointpolicy": ("ResourceExposure", "removes the access point resource policy; effective impact depends on whether the removed policy contained Allow or Deny statements."),
            "s3:deleteaccesspointpolicyforobjectlambda": ("ResourceExposure", "removes the Object Lambda access point resource policy; effective impact depends on whether it contained Allow or Deny statements."),
            "s3:deletebucketpolicy": ("ResourceExposure", "removes the bucket resource policy; effective impact depends on whether the removed policy contained Allow or Deny statements."),
            "s3:putaccessgrantsinstanceresourcepolicy": ("ResourceExposure", "sets the Access Grants instance resource policy, which can grant cross-account access."),
            "s3:putaccesspointpolicy": ("ResourceExposure", "adds or replaces an access point resource policy that can grant or restrict access."),
            "s3:putaccesspointpolicyforobjectlambda": ("ResourceExposure", "adds or replaces an Object Lambda access point resource policy that can grant or restrict access."),
            "s3:putbucketpolicy": ("ResourceExposure", "adds or replaces a bucket resource policy that can grant or restrict access."),
            "s3:putbucketacl": ("ResourceExposure", "changes bucket ACL grants; public or cross-account grants depend on the ACL values and whether ACLs are enabled."),
            "s3:putobjectacl": ("ResourceExposure", "changes object ACL grants; public or cross-account access depends on the ACL values and bucket ownership controls."),
        }
        for action, (category, explanation) in action_contexts.items():
            if action in normalized_expanded:
                analysis_notes.add(f"[ACTION_CONTEXT:{category}] {action} {explanation}")

        for pattern in statement.actions:
            _record_service_wildcard(pattern, service_wildcards)
            wildcard_services = _services_for_wildcard_pattern(pattern)
            for service in wildcard_services:
                service_source_indexes[service].add(index)

        # Wildcard-only actions remain candidates regardless of resource ARN;
        # restrictable actions require Resource='*' unless all-risky mode is enabled.
        if statement.has_fully_unrestricted_resource or include_resource_constrained:
            unrestricted_actions.update(normalized_restrictable)
            for action in normalized_restrictable:
                sensitive_source_indexes[action].add(index)
        elif statement.has_broad_s3_bucket_wildcard:
            unrestricted_actions.update(normalized_restrictable & DATA_EXFILTRATION_ACTIONS)
            unrestricted_actions.update(normalized_restrictable & CREDENTIALS_EXPOSURE_ACTIONS)
            for action in normalized_restrictable & (DATA_EXFILTRATION_ACTIONS | CREDENTIALS_EXPOSURE_ACTIONS):
                sensitive_source_indexes[action].add(index)
        unrestricted_actions.update(normalized_wildcard_only)
        unrestrictable_actions.update(normalized_wildcard_only)
        for action in normalized_wildcard_only:
            sensitive_source_indexes[action].add(index)

        # AWS access levels describe API capability. Security impacts come from
        # the independent action-name/impact catalog below.
        no_resource_arn = (
            statement.has_fully_unrestricted_resource
        ) or include_resource_constrained
        impact_candidates = set(normalized_wildcard_only)
        if no_resource_arn:
            impact_candidates.update(normalized_restrictable)
        for action in impact_candidates:
            for category in _impact_categories(action):
                impact_actions[category].add(action)
                impact_source_indexes[category][action].add(index)

    fully_denied_actions: set[str] = set()
    for action, allow_statements in allow_sources.items():
        if allow_statements and all(
            any(
                action in denied_actions
                and bool(allow.resources)
                and (deny_resources == ("*",) or set(deny_resources) == set(allow.resources))
                and deny_condition == allow.condition
                for denied_actions, deny_resources, deny_condition in deny_statements
            )
            for _, allow in allow_statements
        ):
            fully_denied_actions.add(action)
    for action, allow_statements in allow_sources.items():
        for _, allow in allow_statements:
            for denied_actions, deny_resources, deny_condition in deny_statements:
                if action not in denied_actions:
                    continue
                if (deny_resources, deny_condition) != (allow.resources, allow.condition):
                    analysis_notes.add(
                        f"[INDETERMINATE] Allow and Deny statements both mention {action}, but their resource or condition scopes differ; their interaction is indeterminate and the finding was retained."
                    )
    unrestricted_actions.difference_update(fully_denied_actions)
    unrestrictable_sensitive = unrestrictable_actions - fully_denied_actions
    for actions in impact_actions.values():
        actions.difference_update(fully_denied_actions)
    sensitive_actions = unrestricted_actions | unrestrictable_sensitive
    categories = {
        "DataExfiltration": _canonical_actions(
            sensitive_actions, DATA_EXFILTRATION_ACTIONS | included_actions
        ),
        "CredentialsExposure": _canonical_actions(sensitive_actions, CREDENTIALS_EXPOSURE_ACTIONS),
        **{category: tuple(sorted(actions)) for category, actions in impact_actions.items()},
    }
    paths = tuple(
        name
        for name, required_actions in PRIVILEGE_ESCALATION_PATHS.items()
        if required_actions <= sensitive_actions
    )
    statement_indexes: dict[str, dict[str, tuple[int, ...]]] = {}
    for category, actions in categories.items():
        per_item: dict[str, tuple[int, ...]] = {}
        for action in actions:
            if category in impact_source_indexes:
                indexes = impact_source_indexes[category].get(action, set())
            else:
                indexes = sensitive_source_indexes.get(action, set())
            per_item[action] = tuple(sorted(indexes))
        statement_indexes[category] = per_item
    statement_indexes["ServiceWildcard"] = {
        service: tuple(sorted(indexes)) for service, indexes in service_source_indexes.items()
    }
    statement_indexes["PrivilegeEscalation"] = {
        path: tuple(sorted({
            index
            for action in PRIVILEGE_ESCALATION_PATHS[path]
            for index in sensitive_source_indexes.get(action, set())
        }))
        for path in paths
    }
    return DetectionResult(
        findings=categories,
        privilege_escalation_paths=paths,
        service_wildcards=tuple(sorted(service_wildcards)),
        not_action_statements=tuple(not_action_indexes),
        not_resource_statements=tuple(not_resource_indexes),
        analysis_notes=tuple(sorted(analysis_notes)),
        finding_statement_indexes=statement_indexes,
    )


def _expand_not_actions(
    patterns: tuple[str, ...], effect: str, resources: tuple[str, ...]
) -> tuple[str, ...]:
    """Expand an Allow/NotAction statement into the allowed action complement."""
    if effect != "Allow":
        return ()
    excluded = {action.casefold() for action in expand_actions(patterns)}
    if "*" in resources:
        candidates = all_actions_lowercase()
    else:
        candidates = {action.casefold() for action in actions_matching_resources(resources)}
    return tuple(sorted(candidates - excluded))


def _canonical_actions(matched: set[str], catalog: frozenset[str]) -> tuple[str, ...]:
    return tuple(sorted(matched & catalog))


def _record_service_wildcard(pattern: str, services: set[str]) -> None:
    if pattern == "*":
        services.update(all_service_prefixes())
        return
    if ":" in pattern and pattern.split(":", 1)[1] == "*":
        services.add(pattern.split(":", 1)[0].casefold())


def _services_for_wildcard_pattern(pattern: str) -> tuple[str, ...]:
    if pattern == "*":
        return tuple(all_service_prefixes())
    if ":" in pattern and pattern.split(":", 1)[1] == "*":
        return (pattern.split(":", 1)[0].casefold(),)
    return ()
