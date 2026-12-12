-- name: CreateAuditEvent :exec
INSERT INTO audit_events
    (org_id, actor_type, actor_id, action, resource_type, resource_id, ip, user_agent, details)
VALUES
    (sqlc.arg(org_id), sqlc.arg(actor_type), sqlc.arg(actor_id), sqlc.arg(action),
     sqlc.arg(resource_type), sqlc.arg(resource_id), NULLIF(sqlc.arg(ip)::text, '')::inet,
     sqlc.arg(user_agent), sqlc.arg(details)::text::jsonb);
