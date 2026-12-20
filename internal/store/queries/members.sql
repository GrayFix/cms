-- name: ListOrganizationMembers :many
SELECT u.id AS user_id, u.email, u.display_name, om.role, om.source,
       (u.oidc_subject IS NOT NULL)::boolean AS oidc_user
FROM organization_members om
JOIN users u ON u.id = om.user_id
WHERE om.org_id = $1
ORDER BY u.email, u.id;

-- name: GetOrganizationMember :one
SELECT u.id AS user_id, u.email, u.display_name, om.role, om.source,
       (u.oidc_subject IS NOT NULL)::boolean AS oidc_user
FROM organization_members om
JOIN users u ON u.id = om.user_id
WHERE om.org_id = $1 AND om.user_id = $2;

-- name: UpsertOrganizationMember :exec
INSERT INTO organization_members (org_id, user_id, role)
VALUES ($1, $2, $3)
ON CONFLICT (org_id, user_id) DO UPDATE SET role = EXCLUDED.role, source = 'manual';

-- name: DeleteOrganizationMember :execrows
DELETE FROM organization_members
WHERE org_id = $1 AND user_id = $2;

-- name: CountOrganizationAdmins :one
SELECT count(*)
FROM organization_members
WHERE org_id = $1 AND role = 'org_admin';

-- name: LockOrganization :one
SELECT id
FROM organizations
WHERE id = $1
FOR UPDATE;

-- name: GetTeamByID :one
SELECT *
FROM teams
WHERE id = $1;

-- name: ListTeamMembers :many
SELECT u.id AS user_id, u.email, u.display_name, tm.role, tm.source,
       (u.oidc_subject IS NOT NULL)::boolean AS oidc_user
FROM team_members tm
JOIN users u ON u.id = tm.user_id
WHERE tm.team_id = $1
ORDER BY u.email, u.id;

-- name: GetTeamMember :one
SELECT u.id AS user_id, u.email, u.display_name, tm.role, tm.source,
       (u.oidc_subject IS NOT NULL)::boolean AS oidc_user
FROM team_members tm
JOIN users u ON u.id = tm.user_id
WHERE tm.team_id = $1 AND tm.user_id = $2;

-- name: UpsertTeamMember :exec
INSERT INTO team_members (team_id, user_id, role)
VALUES ($1, $2, $3)
ON CONFLICT (team_id, user_id) DO UPDATE SET role = EXCLUDED.role, source = 'manual';

-- name: DeleteTeamMember :execrows
DELETE FROM team_members
WHERE team_id = $1 AND user_id = $2;

-- name: ListUserAccess :many
SELECT om.org_id,
       om.role::text AS org_role,
       '00000000-0000-0000-0000-000000000000'::uuid AS team_id,
       ''::text AS team_role
FROM organization_members om
WHERE om.user_id = $1
UNION ALL
SELECT t.org_id,
       ''::text AS org_role,
       tm.team_id,
       tm.role::text AS team_role
FROM team_members tm
JOIN teams t ON t.id = tm.team_id
WHERE tm.user_id = $1
ORDER BY org_id, team_id;
