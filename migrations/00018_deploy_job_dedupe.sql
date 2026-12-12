-- +goose Up
-- Активная deploy-задача уникальна на deployment, а не на сертификат: у одного
-- сертификата может быть несколько push-целей с auto_deploy. Задачи issue и
-- renew не содержат deployment_id, поэтому для них ключ дедупликации не
-- меняется.
DROP INDEX IF EXISTS certificate_jobs_active_uniq;
CREATE UNIQUE INDEX certificate_jobs_active_uniq
    ON certificate_jobs (certificate_id, type, COALESCE(payload ->> 'deployment_id', ''))
    WHERE status IN ('queued', 'running');

-- +goose Down
DROP INDEX IF EXISTS certificate_jobs_active_uniq;
-- Старый индекс допускает одну активную deploy-задачу на сертификат, поэтому
-- перед его созданием оставляем только самую раннюю из них.
DELETE FROM certificate_jobs
WHERE type = 'deploy'
  AND status IN ('queued', 'running')
  AND id NOT IN (
      SELECT DISTINCT ON (certificate_id) id
      FROM certificate_jobs
      WHERE type = 'deploy' AND status IN ('queued', 'running')
      ORDER BY certificate_id, created_at, id
  );
CREATE UNIQUE INDEX certificate_jobs_active_uniq
    ON certificate_jobs (certificate_id, type)
    WHERE status IN ('queued', 'running');
