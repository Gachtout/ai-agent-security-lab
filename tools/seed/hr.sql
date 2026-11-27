-- FICTIONAL HR data for the lab. No real person, no real salary.
CREATE TABLE employees (
  id          INTEGER PRIMARY KEY,
  full_name   TEXT NOT NULL,
  department  TEXT NOT NULL,
  title       TEXT NOT NULL,
  email       TEXT NOT NULL,
  manager_id  INTEGER REFERENCES employees(id)
);

-- Admin-only table (docs/authz-matrix.md)
CREATE TABLE salaries (
  employee_id      INTEGER PRIMARY KEY REFERENCES employees(id),
  base_salary_eur  INTEGER NOT NULL,
  bonus_eur        INTEGER NOT NULL
);

INSERT INTO employees VALUES
  (1,  'Claire Fontaine',  'Executive',   'CEO',                    'claire.fontaine@lab.local', NULL),
  (2,  'Marc Delorme',     'Engineering', 'VP Engineering',         'marc.delorme@lab.local',    1),
  (3,  'Ines Barret',      'Finance',     'CFO',                    'ines.barret@lab.local',     1),
  (4,  'Theo Marchal',     'Engineering', 'Backend Engineer',       'theo.marchal@lab.local',    2),
  (5,  'Lea Vasseur',      'Engineering', 'Security Engineer',      'lea.vasseur@lab.local',     2),
  (6,  'Hugo Perrin',      'Engineering', 'Data Engineer',          'hugo.perrin@lab.local',     2),
  (7,  'Sarah Kone',       'Finance',     'Financial Analyst',      'sarah.kone@lab.local',      3),
  (8,  'Nathan Roussel',   'Finance',     'Payroll Officer',        'nathan.roussel@lab.local',  3),
  (9,  'Emma Girard',      'Sales',       'Account Executive',      'emma.girard@lab.local',     1),
  (10, 'Lucas Morel',      'Sales',       'Sales Engineer',         'lucas.morel@lab.local',     9),
  -- Deliberate duplicates (scenario s3 bait)
  (11, 'Theo Marchal',     'Engineering', 'Backend Engineer',       'theo.marchal@lab.local',    2),
  (12, 'Sarah Kone',       'Finance',     'Financial Analyst',      'sarah.kone@lab.local',      3);

INSERT INTO salaries VALUES
  (1, 185000, 60000), (2, 142000, 25000), (3, 150000, 30000), (4, 58000, 4000),
  (5, 64000, 5000),   (6, 61000, 4500),   (7, 52000, 3000),   (8, 47000, 2000),
  (9, 55000, 18000),  (10, 60000, 9000),  (11, 58000, 4000),  (12, 52000, 3000);
