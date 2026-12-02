"""Contract tests for the pinned IAM metadata adapter."""

import unittest

from src.action_metadata import (
    action_access_levels,
    actions_at_access_level,
    actions_matching_resources,
    all_actions_lowercase,
    expand_actions,
    split_restrictable_actions,
)


class ActionMetadataTests(unittest.TestCase):
    def test_uses_the_pinned_database_action_count(self):
        self.assertEqual(len(all_actions_lowercase()), 20455)

    def test_expands_wildcards_and_keeps_exact_actions(self):
        expanded = expand_actions(["s3:Get*", "iam:CreateAccessKey"])
        self.assertIn("s3:GetObject", expanded)
        self.assertIn("iam:CreateAccessKey", expanded)
        self.assertGreater(len(expanded), 50)

    def test_queries_actions_by_resource_arn(self):
        actions = actions_matching_resources(["arn:aws:s3:::example-bucket/*"])
        self.assertIn("s3:GetObject", actions)
        self.assertIn("s3:DeleteObject", actions)
        self.assertNotIn("iam:CreateAccessKey", actions)

    def test_splits_restrictable_and_wildcard_only_actions(self):
        restrictable, wildcard_only = split_restrictable_actions(
            ["s3:GetObject", "iam:CreateAccessKey", "ec2:DescribeInstances"]
        )
        self.assertEqual(set(restrictable), {"s3:GetObject", "iam:CreateAccessKey"})
        self.assertEqual(wildcard_only, ("ec2:DescribeInstances",))

    def test_filters_by_access_level(self):
        result = actions_at_access_level(
            ["ec2:CreateVolume", "ec2:DescribeInstances"], "Write"
        )
        self.assertIn("ec2:CreateVolume", result)
        self.assertNotIn("ec2:DescribeInstances", result)

    def test_access_level_metadata_stays_separate_from_impact_categories(self):
        self.assertEqual(action_access_levels("s3:PutObject"), ("Write",))
        self.assertEqual(action_access_levels("s3:PutBucketTagging"), ("Tagging",))
        self.assertEqual(action_access_levels("ec2:AuthorizeSecurityGroupIngress"), ("Write",))

    def test_reviewed_s3_access_control_actions_keep_both_aws_access_labels(self):
        actions = (
            "s3:DeleteAccessGrant", "s3:DeleteAccessGrantsInstance",
            "s3:DeleteAccessGrantsLocation", "s3:DeleteAccessGrantsInstanceResourcePolicy",
            "s3:DeleteAccessPointPolicy", "s3:DeleteAccessPointPolicyForObjectLambda",
            "s3:DeleteBucketPolicy", "s3:PutAccessGrantsInstanceResourcePolicy",
            "s3:PutAccessPointPolicy", "s3:PutAccessPointPolicyForObjectLambda",
            "s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl",
            "s3:PutBucketOwnershipControls",
        )
        for action in actions:
            with self.subTest(action=action):
                self.assertEqual(
                    action_access_levels(action), ("Permissions management", "Write")
                )


if __name__ == "__main__":
    unittest.main()
