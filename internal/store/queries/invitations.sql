-- name: CreateInvitation :one
INSERT INTO invitations (org_id, team_id, email, role, token_hash, invited_by, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)
RETURNING *;

-- name: GetInvitationByID :one
SELECT i.*,
       o.name AS org_name,
       COALESCE(t.name, '')::text AS team_name
FROM invitations i
JOIN organizations o ON o.id = i.org_id
LEFT JOIN teams t ON t.id = i.team_id
WHERE i.id = $1 AND i.org_id = $2;

-- name: GetInvitationByTokenHash :one
SELECT i.*,
       o.name AS org_name,
       COALESCE(t.name, '')::text AS team_name
FROM invitations i
JOIN organizations o ON o.id = i.org_id
LEFT JOIN teams t ON t.id = i.team_id
WHERE i.token_hash = $1;

-- name: ListPendingInvitations :many
SELECT i.*,
       o.name AS org_name,
       COALESCE(t.name, '')::text AS team_name
FROM invitations i
JOIN organizations o ON o.id = i.org_id
LEFT JOIN teams t ON t.id = i.team_id
WHERE i.org_id = $1
  AND i.accepted_at IS NULL
  AND i.expires_at > now()
ORDER BY i.created_at DESC, i.id;

-- name: DeleteInvitation :execrows
DELETE FROM invitations
WHERE id = $1 AND org_id = $2;

-- name: AcceptInvitation :one
UPDATE invitations
SET accepted_at = now()
WHERE id = $1
  AND accepted_at IS NULL
  AND expires_at > now()
RETURNING *;

-- name: UpsertInvitedOrgMember :exec
INSERT INTO organization_members (org_id, user_id, role, source)
VALUES ($1, $2, $3, 'manual')
ON CONFLICT (org_id, user_id) DO UPDATE
SET role = EXCLUDED.role, source = 'manual';

-- name: UpsertInvitedTeamMember :exec
INSERT INTO team_members (team_id, user_id, role, source)
VALUES ($1, $2, $3, 'manual')
ON CONFLICT (team_id, user_id) DO UPDATE
SET role = EXCLUDED.role, source = 'manual';
