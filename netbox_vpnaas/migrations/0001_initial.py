# Hand-maintained initial migration. Every CI deploy starts NetBox from an empty database
# (ci/scripts/pre-cleanup.sh), so until the first real release schema changes are edited in place
# here (regenerate with `makemigrations netbox_vpnaas` after deleting this file) instead of accumulating
# incremental migrations. CI's `makemigrations netbox_vpnaas --check` fails the build if this file and
# the models ever drift apart.

import django.contrib.postgres.fields
import django.db.models.deletion
import netbox.models.deletion
import netbox_vpnaas.models.security
import taggit.managers
import utilities.json
from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ('extras', '0140_imageattachment_image_size'),
    ]

    operations = [
        migrations.CreateModel(
            name='IKEPolicy',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(auto_now_add=True, null=True)),
                ('last_updated', models.DateTimeField(auto_now=True, null=True)),
                ('custom_field_data', models.JSONField(blank=True, default=dict, encoder=utilities.json.CustomFieldJSONEncoder)),
                ('name', models.CharField(max_length=100, unique=True)),
                ('optional', models.JSONField(blank=True, null=True)),
                ('description', models.CharField(blank=True, max_length=200)),
                ('comments', models.TextField(blank=True)),
                ('ike_version', models.PositiveSmallIntegerField(default=2)),
                ('ike_mode', models.CharField(blank=True, max_length=20, null=True)),
                ('strict_proposals', models.BooleanField(default=True)),
                ('peer_auth_type', models.CharField(default='certificate', max_length=20)),
                ('certificate_auth_method', models.CharField(blank=True, max_length=30, null=True)),
                ('signature_scheme', models.CharField(blank=True, max_length=20, null=True)),
                ('signature_hash', models.CharField(blank=True, max_length=20, null=True)),
                ('user_authentication', models.CharField(default='none', max_length=30)),
                ('ppk_enabled', models.BooleanField(default=False)),
                ('ppk_required', models.BooleanField(blank=True, null=True)),
                ('reauth_time_seconds', models.PositiveIntegerField(blank=True, null=True)),
                ('tags', taggit.managers.TaggableManager(through='extras.TaggedItem', to='extras.Tag')),
            ],
            options={
                'verbose_name': 'IKE Policy',
                'verbose_name_plural': 'IKE Policies',
                'ordering': ('name',),
                'abstract': False,
            },
            bases=(netbox_vpnaas.models.security.OrderedProposalsMixin, netbox_vpnaas.models.security.HiddenFieldsMixin, netbox.models.deletion.DeleteMixin, models.Model),
        ),
        migrations.CreateModel(
            name='IKEProposal',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(auto_now_add=True, null=True)),
                ('last_updated', models.DateTimeField(auto_now=True, null=True)),
                ('custom_field_data', models.JSONField(blank=True, default=dict, encoder=utilities.json.CustomFieldJSONEncoder)),
                ('name', models.CharField(max_length=100, unique=True)),
                ('optional', models.JSONField(blank=True, null=True)),
                ('description', models.CharField(blank=True, max_length=200)),
                ('comments', models.TextField(blank=True)),
                ('addke1', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke1_optional', models.BooleanField(blank=True, null=True)),
                ('addke2', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke2_optional', models.BooleanField(blank=True, null=True)),
                ('addke3', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke3_optional', models.BooleanField(blank=True, null=True)),
                ('addke4', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke4_optional', models.BooleanField(blank=True, null=True)),
                ('addke5', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke5_optional', models.BooleanField(blank=True, null=True)),
                ('addke6', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke6_optional', models.BooleanField(blank=True, null=True)),
                ('addke7', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke7_optional', models.BooleanField(blank=True, null=True)),
                ('ike_version', models.PositiveSmallIntegerField(default=2)),
                ('encryption_algorithms', django.contrib.postgres.fields.ArrayField(base_field=models.CharField(max_length=30))),
                ('integrity_algorithms', django.contrib.postgres.fields.ArrayField(base_field=models.CharField(max_length=30), blank=True, null=True)),
                ('prf_algorithms', django.contrib.postgres.fields.ArrayField(base_field=models.CharField(max_length=30), blank=True, null=True)),
                ('key_exchange_methods', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField())),
                ('lifetime_seconds', models.PositiveIntegerField(default=28800)),
                ('rekey_jitter_seconds', models.PositiveIntegerField(blank=True, null=True)),
                ('tags', taggit.managers.TaggableManager(through='extras.TaggedItem', to='extras.Tag')),
            ],
            options={
                'verbose_name': 'IKE Proposal',
                'verbose_name_plural': 'IKE Proposals',
                'ordering': ('name',),
                'abstract': False,
            },
            bases=(netbox_vpnaas.models.security.HiddenFieldsMixin, netbox.models.deletion.DeleteMixin, models.Model),
        ),
        migrations.CreateModel(
            name='IKEPolicyProposal',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('position', models.PositiveSmallIntegerField(default=0)),
                ('policy', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='proposal_assignments', to='netbox_vpnaas.ikepolicy')),
                ('proposal', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='policy_assignments', to='netbox_vpnaas.ikeproposal')),
            ],
            options={
                'ordering': ('policy', 'position', 'pk'),
            },
        ),
        migrations.AddField(
            model_name='ikepolicy',
            name='proposals',
            field=models.ManyToManyField(related_name='ike_policies', through='netbox_vpnaas.IKEPolicyProposal', to='netbox_vpnaas.ikeproposal'),
        ),
        migrations.CreateModel(
            name='IPsecPolicy',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(auto_now_add=True, null=True)),
                ('last_updated', models.DateTimeField(auto_now=True, null=True)),
                ('custom_field_data', models.JSONField(blank=True, default=dict, encoder=utilities.json.CustomFieldJSONEncoder)),
                ('name', models.CharField(max_length=100, unique=True)),
                ('optional', models.JSONField(blank=True, null=True)),
                ('description', models.CharField(blank=True, max_length=200)),
                ('comments', models.TextField(blank=True)),
                ('strict_proposals', models.BooleanField(default=True)),
                ('lifetime_seconds', models.PositiveIntegerField(default=3600)),
                ('lifetime_kilobytes', models.PositiveBigIntegerField(blank=True, null=True)),
                ('lifetime_packets', models.PositiveBigIntegerField(blank=True, null=True)),
                ('rekey_jitter_seconds', models.PositiveIntegerField(blank=True, null=True)),
                ('replay_window', models.PositiveIntegerField(blank=True, default=32, null=True)),
                ('tfc_padding', models.PositiveIntegerField(blank=True, null=True)),
                ('tags', taggit.managers.TaggableManager(through='extras.TaggedItem', to='extras.Tag')),
            ],
            options={
                'verbose_name': 'IPsec Policy',
                'verbose_name_plural': 'IPsec Policies',
                'ordering': ('name',),
                'abstract': False,
            },
            bases=(netbox_vpnaas.models.security.OrderedProposalsMixin, netbox.models.deletion.DeleteMixin, models.Model),
        ),
        migrations.CreateModel(
            name='IPsecProposal',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(auto_now_add=True, null=True)),
                ('last_updated', models.DateTimeField(auto_now=True, null=True)),
                ('custom_field_data', models.JSONField(blank=True, default=dict, encoder=utilities.json.CustomFieldJSONEncoder)),
                ('name', models.CharField(max_length=100, unique=True)),
                ('optional', models.JSONField(blank=True, null=True)),
                ('description', models.CharField(blank=True, max_length=200)),
                ('comments', models.TextField(blank=True)),
                ('addke1', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke1_optional', models.BooleanField(blank=True, null=True)),
                ('addke2', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke2_optional', models.BooleanField(blank=True, null=True)),
                ('addke3', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke3_optional', models.BooleanField(blank=True, null=True)),
                ('addke4', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke4_optional', models.BooleanField(blank=True, null=True)),
                ('addke5', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke5_optional', models.BooleanField(blank=True, null=True)),
                ('addke6', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke6_optional', models.BooleanField(blank=True, null=True)),
                ('addke7', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('addke7_optional', models.BooleanField(blank=True, null=True)),
                ('protocol', models.CharField(default='esp', max_length=10)),
                ('encryption_algorithms', django.contrib.postgres.fields.ArrayField(base_field=models.CharField(max_length=30), blank=True, null=True)),
                ('integrity_algorithms', django.contrib.postgres.fields.ArrayField(base_field=models.CharField(max_length=30), blank=True, null=True)),
                ('pfs_key_exchange_methods', django.contrib.postgres.fields.ArrayField(base_field=models.PositiveSmallIntegerField(), blank=True, null=True)),
                ('esn', models.CharField(default='noesn', max_length=10)),
                ('tags', taggit.managers.TaggableManager(through='extras.TaggedItem', to='extras.Tag')),
            ],
            options={
                'verbose_name': 'IPsec Proposal',
                'verbose_name_plural': 'IPsec Proposals',
                'ordering': ('name',),
                'abstract': False,
            },
            bases=(netbox_vpnaas.models.security.HiddenFieldsMixin, netbox.models.deletion.DeleteMixin, models.Model),
        ),
        migrations.CreateModel(
            name='IPsecPolicyProposal',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ('position', models.PositiveSmallIntegerField(default=0)),
                ('policy', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='proposal_assignments', to='netbox_vpnaas.ipsecpolicy')),
                ('proposal', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='policy_assignments', to='netbox_vpnaas.ipsecproposal')),
            ],
            options={
                'ordering': ('policy', 'position', 'pk'),
            },
        ),
        migrations.AddField(
            model_name='ipsecpolicy',
            name='proposals',
            field=models.ManyToManyField(related_name='ipsec_policies', through='netbox_vpnaas.IPsecPolicyProposal', to='netbox_vpnaas.ipsecproposal'),
        ),
        migrations.AddConstraint(
            model_name='ikepolicyproposal',
            constraint=models.UniqueConstraint(fields=('policy', 'proposal'), name='netbox_vpnaas_ikepolicyproposal_unique'),
        ),
        migrations.AddConstraint(
            model_name='ipsecpolicyproposal',
            constraint=models.UniqueConstraint(fields=('policy', 'proposal'), name='netbox_vpnaas_ipsecpolicyproposal_unique'),
        ),
    ]
