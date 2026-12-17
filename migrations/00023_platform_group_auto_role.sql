-- +goose Up
-- Платформенная группа всегда даёт platform_admin. Добавляем роль уже
-- существующим группам, созданным до автоматического назначения.
INSERT INTO local_group_grants (local_group_id, scope, role)
SELECT g.id, 'platform', 'platform_admin'
FROM local_groups g
WHERE g.org_id IS NULL
  AND NOT EXISTS (
      SELECT 1
      FROM local_group_grants gr
      WHERE gr.local_group_id = g.id
        AND gr.scope = 'platform'
        AND gr.role = 'platform_admin'
  );

-- +goose Down
-- Намеренно не удаляем роли: без platform_admin платформенная группа
-- становится бесполезной, а ручные платформенные гранты неотличимы от
-- автоматически созданных.
SELECT 1;
