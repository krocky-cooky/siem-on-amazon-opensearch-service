# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
__copyright__ = ('Copyright Amazon.com, Inc. or its affiliates. '
                 'All Rights Reserved.')
__version__ = '2.10.6'
__license__ = 'MIT-0'
__author__ = 'Akihiro Nakajima'
__url__ = 'https://github.com/aws-samples/siem-on-amazon-opensearch-service'

import hashlib
import pathlib

import aws_cdk as cdk
from aws_cdk import aws_iam, aws_opensearchservice


class OpenSearchUi(object):
    """Optional OpenSearch UI application for a managed domain.

    Disabled by default. When enabled, the application uses IAM
    authentication. The endpoint of an OpenSearch UI application is public
    by default, and every request needs an IAM principal that is allowed
    opensearch:ApplicationAccessAll. A managed policy is created for the
    users. It is not attached to anybody. See docs/opensearch_ui.md.
    """

    def __init__(self, scope, PARTITION: str, cfn_parameters_dict: dict,
                 cfn_conditions_dict: dict, aes_domain, aos_domain_arn: str,
                 aes_config=None, lambda_configure_es=None,
                 deploy_session_arn=None):
        self.scope = scope
        self.PARTITION = PARTITION
        self.enable = cfn_parameters_dict['enable_opensearch_ui']
        self.name = cfn_parameters_dict['opensearch_ui_name']
        self.admin_arn = cfn_parameters_dict['opensearch_ui_admin_arn']
        self.source_cidrs = cfn_parameters_dict['opensearch_ui_source_cidrs']
        self.read_all = cfn_parameters_dict['opensearch_ui_read_all']
        self.is_managed_cluster = cfn_conditions_dict['is_managed_cluster']
        self.aes_domain = aes_domain
        self.aos_domain_arn = aos_domain_arn
        self.aes_config = aes_config
        self.lambda_configure_es = lambda_configure_es
        self.deploy_session_arn = deploy_session_arn

    def create(self):
        scope = self.scope
        create_ui = cdk.CfnCondition(
            scope, 'CreateOpenSearchUi',
            expression=cdk.Fn.condition_and(
                cdk.Fn.condition_equals(self.enable.value_as_string, 'true'),
                self.is_managed_cluster))
        has_admin = cdk.CfnCondition(
            scope, 'HasOpenSearchUiAdmin',
            expression=cdk.Fn.condition_not(cdk.Fn.condition_equals(
                self.admin_arn.value_as_string, '')))
        has_cidrs = cdk.CfnCondition(
            scope, 'HasOpenSearchUiSourceCidrs',
            expression=cdk.Fn.condition_not(cdk.Fn.condition_equals(
                self.source_cidrs.value_as_string, '')))

        app = aws_opensearchservice.CfnApplication(
            scope, 'OpenSearchUiApplication',
            name=self.name.value_as_string,
            data_sources=[
                aws_opensearchservice.CfnApplication.DataSourceProperty(
                    data_source_arn=self.aos_domain_arn,
                    data_source_description=(
                        'SIEM on Amazon OpenSearch Service'))],
            # IAM authentication only: IamIdentityCenterOptions is not set
            app_configs=self._app_configs(has_admin),
        )
        app.cfn_options.condition = create_ui
        self._app = app
        app.node.add_dependency(self.aes_domain)

        app_arn = (
            f'arn:{self.PARTITION}:opensearch:{cdk.Aws.REGION}:'
            f'{cdk.Aws.ACCOUNT_ID}:application/{app.attr_id}')
        allow_ui = {
            'Effect': 'Allow',
            'Action': 'opensearch:ApplicationAccessAll',
            'Resource': app_arn,
            # restrict the source of authenticated requests, if specified
            'Condition': cdk.Fn.condition_if(
                has_cidrs.logical_id,
                {'IpAddress': {'aws:SourceIp': cdk.Fn.split(
                    ' ', self.source_cidrs.value_as_string)}},
                cdk.Aws.NO_VALUE),
        }
        policy = aws_iam.CfnManagedPolicy(
            scope, 'OpenSearchUiAccessPolicy',
            description=('Allow sign-in to the OpenSearch UI application of '
                         'SIEM on Amazon OpenSearch Service. Attach it to '
                         'the IAM roles of analysts'),
            policy_document={
                'Version': '2012-10-17',
                'Statement': [
                    allow_ui,
                    {'Effect': 'Allow', 'Action': 'es:GetApplication',
                     'Resource': app_arn},
                ]})
        policy.cfn_options.condition = create_ui

        self._import_saved_objects(create_ui)

        output_id = cdk.CfnOutput(
            scope, 'OpenSearchUiApplicationId',
            description=('ID of the OpenSearch UI application. The endpoint '
                         'is shown by "aws opensearch get-application". It '
                         'is reachable from the internet, and needs an IAM '
                         'principal allowed opensearch:ApplicationAccessAll'),
            value=app.attr_id)
        output_id.condition = create_ui
        output_policy = cdk.CfnOutput(
            scope, 'OpenSearchUiAccessPolicyArn',
            description='Managed policy to attach to the roles of analysts',
            value=policy.ref)
        output_policy.condition = create_ui
        return app

    def _import_saved_objects(self, create_ui):
        """Import the dashboards into the application after the domain is
        configured. The configuration Lambda function finds the application
        by name, and imports the saved objects with the data source of the
        application. The import step does not fail the deployment."""
        if self.aes_config is None or self.lambda_configure_es is None:
            return
        ui_name = cdk.Fn.condition_if(
            create_ui.logical_id, self.name.value_as_string, '').to_string()
        self.lambda_configure_es.add_environment(
            'OPENSEARCH_UI_NAME', ui_name)
        self.lambda_configure_es.add_to_role_policy(aws_iam.PolicyStatement(
            actions=['opensearch:ListApplications'], resources=['*']))
        self.lambda_configure_es.add_to_role_policy(aws_iam.PolicyStatement(
            actions=['opensearch:GetApplication',
                     'es:GetApplication',
                     'opensearch:ApplicationAccessAll'],
            resources=[f'arn:{self.PARTITION}:opensearch:{cdk.Aws.REGION}:'
                       f'{cdk.Aws.ACCOUNT_ID}:application/*']))
        read_all = cdk.Fn.condition_if(
            create_ui.logical_id, self.read_all.value_as_string,
            'false').to_string()
        self.lambda_configure_es.add_environment(
            'OPENSEARCH_UI_READ_ALL', read_all)
        self.aes_config.add_override(
            'Properties.OpenSearchUiReadAll', read_all)
        # run the configuration again when the application is toggled
        self.aes_config.add_override('Properties.OpenSearchUiName', ui_name)
        self.aes_config.add_override(
            'Properties.OpenSearchUiAdmin', self.admin_arn.value_as_string)
        # and when the saved objects are updated
        saved_objects = pathlib.Path(__file__).parents[2].joinpath(
            'saved_objects')
        digest = hashlib.sha256()
        for path in sorted(saved_objects.glob('dashboard*.ndjson')):
            digest.update(path.read_bytes())
        self.aes_config.add_override(
            'Properties.SavedObjectsHash', digest.hexdigest())
        # create the application before the configuration
        self.aes_config.add_dependency(self._app)

    def _app_configs(self, has_admin):
        """The session of the configuration Lambda function is an
        administrator of the application, so that it can import the
        dashboards. The ARN must be the assumed-role session ARN
        (arn:aws:sts::<account>:assumed-role/<role>/<function>): the ARN of
        the IAM role is not recognized. OpenSearchUiAdminArn is added to it,
        if specified. Several administrators are separated by commas."""
        key = 'opensearchDashboards.dashboardAdmin.users'
        if not self.deploy_session_arn:
            return cdk.Fn.condition_if(
                has_admin.logical_id,
                [{'Key': key, 'Value': self.admin_arn.value_as_string}],
                cdk.Aws.NO_VALUE)
        return cdk.Fn.condition_if(
            has_admin.logical_id,
            [{'Key': key, 'Value': cdk.Fn.join(
                ',', [self.admin_arn.value_as_string,
                      self.deploy_session_arn])}],
            [{'Key': key, 'Value': self.deploy_session_arn}])
