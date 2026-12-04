-- Service 8 (Taha Ramadan), Sprint 2 optimisation (Req 4): indexes applied when the service starts.
-- A user's notifications (GET /notifications/user/<id>, search by user and status) without a full scan.
CREATE INDEX IF NOT EXISTS idx_notifications_user_status ON notifications (user_id, status);
