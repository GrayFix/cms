-- name: ListOIDCOrgMemberships :many
SELECT org_id, role::text AS role
FROM organization_members
WHERE user_id = $1 AND source = 'oidc'
ORDER BY org_id;

-- name: ListOIDCTeamMemberships :many
SELECT team_id, role::text AS role
FROM team_members
WHERE user_id = $1 AND source = 'oidc'
ORDER BY team_id;

-- name: UpsertOIDCOrgMember :exec
INSERT INTO organization_members (org_id, user_id, role, source)
VALUES ($1, $2, $3, 'oidc')
ON CONFLICT (org_id, user_id) DO UPDATE
SET role = EXCLUDED.role
WHERE organization_members.source = 'oidc';

-- name: UpsertOIDCTeamMember :exec
INSERT INTO team_members (team_id, user_id, role, source)
VALUES ($1, $2, $3, 'oidc')
ON CONFLICT (team_id, user_id) DO UPDATE
SET role = EXCLUDED.role
WHERE team_members.source = 'oidc';

-- name: DeleteOIDCOrgMember :execrows
DELETE FROM organization_members
WHERE org_id = $1 AND user_id = $2 AND source = 'oidc';

-- name: DeleteOIDCTeamMember :execrows
DELETE FROM team_members
WHERE team_id = $1 AND user_id = $2 AND source = 'oidc';

-- name: SetOIDCPlatformAdmin :execrows
UPDATE users
SET is_platform_admin = $2,
    platform_admin_source = CASE
        WHEN $2 AND platform_admin_source = 'local' AND is_platform_admin THEN 'local'
        WHEN $2 THEN 'oidc'
        ELSE 'local'
    END
WHERE id = $1
  AND (platform_admin_source = 'oidc' OR $2);

-- name: UpsertDomainGroups :exec
INSERT INTO domain_groups (name)
SELECT DISTINCT name
FROM unnest(sqlc.arg(names)::text[]) AS name
ON CONFLICT (name) DO UPDATE SET last_seen_at = now();

-- name: UpsertUserDomainGroups :exec
INSERT INTO user_domain_groups (user_id, domain_group_id)
SELECT sqlc.arg(user_id), id
FROM domain_groups
WHERE name = ANY(sqlc.arg(names)::text[])
ON CONFLICT (user_id, domain_group_id) DO UPDATE SET last_seen_at = now();

-- name: ListDomainGroupBindings :many
SELECT d.name AS domain_group_name, l.local_group_id,
       gr.scope, gr.org_id, gr.team_id, gr.role
FROM domain_group_links l
JOIN domain_groups d ON d.id = l.domain_group_id
LEFT JOIN local_group_grants gr ON gr.local_group_id = l.local_group_id
WHERE d.name = ANY(sqlc.arg(names)::text[])
ORDER BY lower(d.name), l.local_group_id, gr.id;

-- name: ListDomainGroups :many
SELECT g.id, g.name, g.first_seen_at, g.last_seen_at,
       count(u.user_id)::bigint AS user_count
FROM domain_groups g
LEFT JOIN user_domain_groups u ON u.domain_group_id = g.id
GROUP BY g.id
ORDER BY lower(g.name);

-- name: ListLocalGroups :many
SELECT g.id, g.org_id, g.name, g.description, g.created_by, g.created_at, g.updated_at,
       o.name AS org_name,
       (SELECT count(*) FROM domain_group_links l WHERE l.local_group_id = g.id)::bigint AS domain_group_count,
       (SELECT count(DISTINCT u.user_id)
        FROM domain_group_links l
        JOIN user_domain_groups u ON u.domain_group_id = l.domain_group_id
        WHERE l.local_group_id = g.id)::bigint AS user_count
FROM local_groups g
LEFT JOIN organizations o ON o.id = g.org_id
WHERE (sqlc.narg(org_id)::uuid IS NULL OR g.org_id = sqlc.narg(org_id))
ORDER BY lower(g.name);

-- name: CreateLocalGroup :one
INSERT INTO local_groups (org_id, name, description, created_by)
VALUES ($1, $2, $3, $4)
RETURNING id, org_id, name, description, created_by, created_at, updated_at;

-- name: UpdateLocalGroup :one
UPDATE local_groups
SET name = $2, description = $3
WHERE id = $1
RETURNING id, org_id, name, description, created_by, created_at, updated_at;

-- name: DeleteLocalGroup :execrows
DELETE FROM local_groups WHERE id = $1;

-- name: ListLocalGroupGrants :many
SELECT gr.id, gr.local_group_id, gr.scope, gr.org_id, gr.team_id, gr.role, gr.created_at,
       o.name AS org_name, t.name AS team_name
FROM local_group_grants gr
LEFT JOIN organizations o ON o.id = gr.org_id
LEFT JOIN teams t ON t.id = gr.team_id
WHERE gr.local_group_id = $1
ORDER BY gr.scope, gr.role;

-- name: CreateLocalGroupGrant :one
INSERT INTO local_group_grants (local_group_id, scope, org_id, team_id, role)
VALUES ($1, $2, $3, $4, $5)
RETURNING id, local_group_id, scope, org_id, team_id, role, created_at;

-- name: DeleteLocalGroupGrant :execrows
DELETE FROM local_group_grants WHERE id = $1 AND local_group_id = $2;

-- name: GetDomainGroupByID :one
SELECT id, name, first_seen_at, last_seen_at
FROM domain_groups
WHERE id = $1;

-- name: ListDomainGroupLinks :many
SELECT l.id, l.domain_group_id, l.local_group_id, l.created_by, l.created_at,
       d.name AS domain_group_name, g.name AS local_group_name, g.org_id AS local_group_org_id
FROM domain_group_links l
JOIN domain_groups d ON d.id = l.domain_group_id
JOIN local_groups g ON g.id = l.local_group_id
ORDER BY lower(d.name), lower(g.name);

-- name: CreateDomainGroupLink :one
INSERT INTO domain_group_links (domain_group_id, local_group_id, created_by)
VALUES ($1, $2, $3)
ON CONFLICT (domain_group_id, local_group_id) DO NOTHING
RETURNING id, domain_group_id, local_group_id, created_by, created_at;

-- name: DeleteDomainGroupLink :execrows
DELETE FROM domain_group_links
WHERE local_group_id = $1 AND domain_group_id = $2;
