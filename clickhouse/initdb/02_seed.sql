-- Division -> product suite mapping (synthetic demo). product_suite must equal
-- the DefectDojo Product Type name exactly. Findings come from the DefectDojo
-- sync, not from this file.
-- 'legacy-tools' is intentionally absent: it exercises the unmapped-suite path.

INSERT INTO security.product_suites (division, product_suite) VALUES
    ('payments',   'gateway'),  ('payments',   'billing'),   ('payments',   'fraud'),
    ('retail',     'storefront'), ('retail',   'loyalty'),
    ('enterprise', 'erp'),      ('enterprise', 'hr-portal'),
    ('platform',   'ci-cd'),    ('platform',   'observability'), ('platform', 'identity'),
    ('data',       'warehouse'), ('data',      'ml-platform');
