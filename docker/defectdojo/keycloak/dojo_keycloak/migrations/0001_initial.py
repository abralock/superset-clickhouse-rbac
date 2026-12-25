import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("dojo", "0318_remove_tool_types_and_configurations"),
    ]

    operations = [
        migrations.CreateModel(
            name="KeycloakIdentity",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("issuer", models.CharField(max_length=255)),
                ("sub", models.CharField(max_length=255)),
                ("created", models.DateTimeField(auto_now_add=True)),
                ("user", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="keycloak_identity", to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name="KeycloakGrant",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("identity", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="grants", to="dojo_keycloak.keycloakidentity")),
                ("product_type", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="+", to="dojo.product_type")),
            ],
        ),
        migrations.AddConstraint(
            model_name="keycloakidentity",
            constraint=models.UniqueConstraint(fields=("issuer", "sub"), name="dojo_keycloak_issuer_sub_uniq"),
        ),
        migrations.AddConstraint(
            model_name="keycloakgrant",
            constraint=models.UniqueConstraint(fields=("identity", "product_type"), name="dojo_keycloak_grant_uniq"),
        ),
    ]
