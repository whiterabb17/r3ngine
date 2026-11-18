from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('startScan', '0074_impactassessment_llm_report_remediation'),
    ]

    operations = [
        migrations.AddField(
            model_name='dork',
            name='query',
            field=models.CharField(blank=True, max_length=2000, null=True),
        ),
        migrations.AddField(
            model_name='dork',
            name='provider',
            field=models.CharField(blank=True, max_length=100, null=True),
        ),
        migrations.AddField(
            model_name='dork',
            name='title',
            field=models.CharField(blank=True, max_length=500, null=True),
        ),
        migrations.AddField(
            model_name='dork',
            name='snippet',
            field=models.CharField(blank=True, max_length=2000, null=True),
        ),
        migrations.AddField(
            model_name='dork',
            name='category',
            field=models.CharField(blank=True, max_length=200, null=True),
        ),
        migrations.AddField(
            model_name='dork',
            name='found_at',
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
