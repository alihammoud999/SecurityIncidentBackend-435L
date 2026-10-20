"""Data access for the ``notifications`` table."""

from database import Repository


class NotificationRepository(Repository):
    table = "notifications"
    id_column = "notification_id"
    columns = ("user_id", "title", "message", "notification_type", "severity_level", "status",
               "creation_date", "read_date")
