-- Synthetic demo data: 5 divisions, 2-3 product suites each, ~200k findings
-- over the last 180 days. Replace with your real scanner ingestion.

INSERT INTO security.product_suites (division, product_suite) VALUES
    ('payments',   'gateway'),  ('payments',   'billing'),   ('payments',   'fraud'),
    ('retail',     'storefront'), ('retail',   'loyalty'),
    ('enterprise', 'erp'),      ('enterprise', 'hr-portal'),
    ('platform',   'ci-cd'),    ('platform',   'observability'), ('platform', 'identity'),
    ('data',       'warehouse'), ('data',      'ml-platform');

INSERT INTO security.repo_scan_results
SELECT
    now() - toIntervalSecond(rand(1) % (180 * 86400))                AS scanned_at,
    s.division                                                         AS division,
    s.product_suite                                                    AS product_suite,
    concat(s.product_suite, '-', ['api', 'web', 'worker', 'lib', 'infra'][(rand(2) % 5) + 1]) AS repo,
    ['sast', 'sca', 'secrets', 'iac', 'container'][(rand(3) % 5) + 1]  AS scanner,
    ['critical', 'high', 'medium', 'low', 'info'][(rand(4) % 5) + 1]   AS severity,
    concat('RULE-', toString(rand(5) % 400))                           AS rule_id,
    concat('src/', toString(rand(6) % 50), '/file_', toString(rand(7) % 200), '.py') AS file_path,
    ['open', 'open', 'open', 'fixed', 'suppressed'][(rand(8) % 5) + 1] AS status
FROM numbers(200000) AS n
INNER JOIN
(
    SELECT division, product_suite, row_number() OVER () - 1 AS idx
    FROM security.product_suites
) AS s ON s.idx = n.number % 12;
