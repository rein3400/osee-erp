import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('taxes', '0015_chat_review_requests'),
    ]

    operations = [
        migrations.AlterField(
            model_name='taxchatreviewevent',
            name='review',
            field=models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='events', to='taxes.taxchatreviewrequest'),
        ),
    ]
