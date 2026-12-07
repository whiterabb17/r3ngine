import ipaddress

from django.db import migrations


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_cidr(value: str) -> bool:
    if '/' not in (value or ''):
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def backfill_target_types(apps, schema_editor):
    Domain = apps.get_model('targetApp', 'Domain')

    for domain in Domain.objects.filter(target_type='domain').iterator():
        name = (domain.name or '').strip()
        cidr_field = (domain.ip_address_cidr or '').strip()

        if cidr_field and cidr_field == name and _is_ip(name):
            domain.target_type = 'ip'
            domain.save(update_fields=['target_type'])
            continue

        if _is_cidr(name):
            domain.target_type = 'cidr'
            domain.save(update_fields=['target_type'])
            continue

        if _is_ip(name):
            domain.target_type = 'ip'
            if not domain.ip_address_cidr:
                domain.ip_address_cidr = name
                domain.save(update_fields=['target_type', 'ip_address_cidr'])
            else:
                domain.save(update_fields=['target_type'])


def noop_reverse(apps, schema_editor):
    # Irreversible data repair — leave types as-is on reverse.
    pass


class Migration(migrations.Migration):

    dependencies = [
        ('targetApp', '0011_domain_manual_subdomains'),
    ]

    operations = [
        migrations.RunPython(backfill_target_types, noop_reverse),
    ]
