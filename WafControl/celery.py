import os
from celery import Celery
from celery.schedules import crontab

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'WafControl.settings')
app = Celery('WafControl')
app.config_from_object('django.conf:settings', namespace='CELERY')
app.autodiscover_tasks()

app.conf.beat_schedule = {
    'update-dashboard-stats-every-1-minute': {
        'task': 'wafinstaller.tasks.update_dashboard_stats',
        'schedule': crontab(minute='*/1'),
        'options': {'expires': 55},
    },

    # Separate schedules; each task self-skips if server kind mismatches.
    'update-waf-attacks-apache-every-1-minute': {
        'task': 'wafinstaller.tasks.update_waf_attacks_apache',
        'schedule': crontab(minute='*/1'),
        'options': {'expires': 55},
    },
    'update-waf-attacks-nginx-every-1-minute': {
        'task': 'wafinstaller.tasks.update_waf_attacks_nginx',
        'schedule': crontab(minute='*/1'),
        'options': {'expires': 55},
    },

    'delete-old-attacks-daily': {
        'task': 'wafinstaller.tasks.delete_old_attacks',
        'schedule': crontab(hour=3, minute=0),
    },
    'update-geoip-database-daily': {
        'task': 'wafinstaller.tasks.update_geoip_database',
        'schedule': crontab(hour=5, minute=41),
    },
    'refresh-ip-list-feeds-every-6-hours': {
        'task': 'wafinstaller.tasks.refresh_ip_list_feeds',
        'schedule': crontab(hour='*/6', minute=23),
    },
    # Each site has its own interval (5 s or more); the task only probes the sites that are due.
    'check-backend-health-every-5-seconds': {
        'task': 'wafinstaller.tasks.check_backend_health',
        'schedule': 5.0,
        'options': {'expires': 4},
    },
    'process-site-logs-every-10-seconds': {
        'task': 'wafinstaller.tasks.process_site_logs',
        'schedule': 10.0,
        'options': {'expires': 9},
    },
    'renew-site-certificates-daily': {
        'task': 'wafinstaller.tasks.renew_site_certificates',
        'schedule': crontab(hour=4, minute=17),
    },
    'send-due-reports-every-5-minutes': {
        'task': 'wafinstaller.tasks.send_due_reports',
        'schedule': crontab(minute='*/5'),
        'options': {'expires': 270},
    },
    'fetch-crs-versions-every-12h': {
        'task': 'wafinstaller.tasks.fetch_crs_versions_task',
        'schedule': crontab(minute=0, hour='*/12'),
    },
}
