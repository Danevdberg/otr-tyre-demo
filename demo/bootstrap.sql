-- Minimal stand-in for the parts of a Supabase Postgres that our migrations
-- touch (roles, auth schema, storage schema), so they can be tested in PGlite
-- without Docker. NOT used in real deployments.

create role anon nologin;
create role authenticated nologin;
create role service_role nologin bypassrls;

create schema if not exists extensions;
create schema auth;
create schema storage;

create table auth.users (
  instance_id uuid,
  id uuid primary key,
  aud text,
  role text,
  email text,
  phone text,
  encrypted_password text,
  email_confirmed_at timestamptz,
  raw_app_meta_data jsonb,
  raw_user_meta_data jsonb,
  created_at timestamptz,
  updated_at timestamptz,
  confirmation_token text,
  email_change text,
  email_change_token_new text,
  recovery_token text
);

create table auth.identities (
  id uuid primary key,
  user_id uuid references auth.users (id),
  provider_id text,
  identity_data jsonb,
  provider text,
  last_sign_in_at timestamptz,
  created_at timestamptz,
  updated_at timestamptz
);

-- Same contract as Supabase: the JWT "sub" claim of the current request.
create function auth.uid() returns uuid language sql stable as $$
  select nullif(coalesce(current_setting('request.jwt.claim.sub', true),
                         current_setting('request.jwt.claims', true)::jsonb ->> 'sub'), '')::uuid
$$;

create table storage.buckets (
  id text primary key,
  name text,
  public boolean,
  file_size_limit bigint,
  allowed_mime_types text[]
);
create table storage.objects (
  id uuid primary key default gen_random_uuid(),
  bucket_id text references storage.buckets (id),
  name text not null
);
alter table storage.objects enable row level security;
-- Supabase: folder segments of a path, excluding the file name.
create function storage.foldername(name text) returns text[] language sql immutable as $$
  select (string_to_array(name, '/'))[1:array_length(string_to_array(name, '/'), 1) - 1]
$$;

grant usage on schema public, auth, storage, extensions to anon, authenticated, service_role;
grant execute on function auth.uid() to anon, authenticated;
grant select, insert on storage.objects to authenticated;
-- Supabase grants table privileges to API roles by default; mirror that.
alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
alter default privileges in schema public grant all on functions to anon, authenticated, service_role;

;
-- 20261219000001_foundation.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0001: foundation
--   * private `app` schema for helper functions (not exposed via the API)
--   * shared trigger functions (updated_at, created_by, hard-delete guard)
-- Idempotent: safe to run more than once.
-- =============================================================================

create extension if not exists pgcrypto with schema extensions;

create schema if not exists app;
comment on schema app is 'Private helper functions. Not exposed through PostgREST.';

-- -----------------------------------------------------------------------------
-- updated_at: always stamped by the server, never trusted from the client
-- -----------------------------------------------------------------------------
create or replace function app.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

-- -----------------------------------------------------------------------------
-- created_by: default to the signed-in user, and never allow it to change
-- -----------------------------------------------------------------------------
create or replace function app.set_created_by()
returns trigger
language plpgsql
as $$
begin
  if tg_op = 'INSERT' then
    new.created_by := coalesce(new.created_by, auth.uid());
  elsif tg_op = 'UPDATE' then
    new.created_by := old.created_by;
  end if;
  return new;
end;
$$;

-- -----------------------------------------------------------------------------
-- Soft deletes only: assets, readings and fitment records may never be
-- hard-deleted, not even by the service role. Use public.soft_delete_record().
-- (TRUNCATE during local `supabase db reset` is unaffected.)
-- -----------------------------------------------------------------------------
create or replace function app.prevent_hard_delete()
returns trigger
language plpgsql
as $$
begin
  raise exception 'Hard deletes are not allowed on %. Set deleted_at instead (public.soft_delete_record).', tg_table_name
    using errcode = 'P0001';
end;
$$;

;
-- 20261219000002_core_tables.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0002: core tables
--
-- Canonical storage units (convert for display only — see src/lib/units.ts):
--   tread    -> millimetres (mm)
--   pressure -> kilopascals (kPa)
--   meters   -> the vehicle's own meter_unit (km or hrs)
--   money    -> numeric(12,2) in the row's currency
--
-- Universal rules: every core table carries company_id, created_by,
-- created_at, updated_at, deleted_at. Child rows reference parents through
-- composite (id, company_id) foreign keys, so a row can never point at another
-- tenant's data even if someone guesses a UUID.
-- Idempotent: safe to run more than once.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- companies — tenant root + white-label branding + unit defaults
-- -----------------------------------------------------------------------------
create table if not exists public.companies (
  id             uuid primary key default gen_random_uuid(),
  name           text not null check (length(trim(name)) > 0),
  logo_url       text,
  primary_color  text not null default '#1F6FEB' check (primary_color ~ '^#[0-9A-Fa-f]{6}$'),
  report_header  text,
  unit_system    text not null default 'metric' check (unit_system in ('metric', 'imperial')),
  tread_unit     text check (tread_unit in ('mm', '32nds')),            -- null = follow unit_system
  pressure_unit  text check (pressure_unit in ('bar', 'kPa', 'psi')),   -- null = follow unit_system
  currency       text not null default 'ZAR' check (currency in ('ZAR', 'USD')),
  timezone       text not null default 'Africa/Johannesburg',
  created_by     uuid,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now(),
  deleted_at     timestamptz
);

-- -----------------------------------------------------------------------------
-- sites — mines, quarries, depots, yards
-- -----------------------------------------------------------------------------
create table if not exists public.sites (
  id             uuid primary key default gen_random_uuid(),
  company_id     uuid not null references public.companies (id),
  name           text not null check (length(trim(name)) > 0),
  location_code  text,
  created_by     uuid,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now(),
  deleted_at     timestamptz,
  unique (id, company_id)
);
create index if not exists sites_company_idx on public.sites (company_id) where deleted_at is null;
create unique index if not exists sites_location_code_uniq
  on public.sites (company_id, lower(location_code))
  where deleted_at is null and location_code is not null;

-- -----------------------------------------------------------------------------
-- profiles — extends auth.users with tenant + role
-- -----------------------------------------------------------------------------
create table if not exists public.profiles (
  id               uuid primary key references auth.users (id) on delete restrict,
  company_id       uuid not null references public.companies (id),
  full_name        text not null default '',
  email            text,
  phone            text,
  role             text not null default 'fitter' check (role in ('admin', 'supervisor', 'manager', 'fitter')),
  assigned_site_id uuid,
  created_by       uuid,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  deleted_at       timestamptz,
  unique (id, company_id),
  foreign key (assigned_site_id, company_id) references public.sites (id, company_id)
);
create index if not exists profiles_company_idx on public.profiles (company_id);

-- -----------------------------------------------------------------------------
-- vehicles — machines; axle_config is the JSON wheel layout (see PROJECT_SPEC.md)
-- current_meter is the raw gauge value; meter_offset accumulates meter
-- replacements/resets so lifetime = current_meter + meter_offset never goes
-- backwards. Both are maintained by meter_events — do not edit directly.
-- -----------------------------------------------------------------------------
create table if not exists public.vehicles (
  id                       uuid primary key default gen_random_uuid(),
  company_id               uuid not null references public.companies (id),
  site_id                  uuid not null,
  fleet_number             text not null check (length(trim(fleet_number)) > 0),
  machine_type             text not null,
  axle_config              jsonb not null check (
                             jsonb_typeof(axle_config) = 'object'
                             and jsonb_typeof(axle_config -> 'axles') = 'array'
                             and jsonb_array_length(axle_config -> 'axles') > 0),
  current_meter            numeric(12,1) not null default 0 check (current_meter >= 0),
  meter_offset             numeric(12,1) not null default 0,
  meter_unit               text not null default 'hrs' check (meter_unit in ('km', 'hrs')),
  inspection_interval_days integer not null default 7 check (inspection_interval_days between 1 and 365),
  is_sample                boolean not null default false,
  created_by               uuid,
  created_at               timestamptz not null default now(),
  updated_at               timestamptz not null default now(),
  deleted_at               timestamptz,
  unique (id, company_id),
  foreign key (site_id, company_id) references public.sites (id, company_id)
);
create index if not exists vehicles_site_idx on public.vehicles (company_id, site_id) where deleted_at is null;
create unique index if not exists vehicles_fleet_number_uniq
  on public.vehicles (company_id, lower(fleet_number)) where deleted_at is null;

-- -----------------------------------------------------------------------------
-- meter_events — readings, resets and meter replacements
--   reading:              new_meter >= old_meter, offset_applied = 0
--   reset / replacement:  offset_applied = old_meter - new_meter (added to the
--                         vehicle's meter_offset so lifetime never goes negative)
-- old_meter and offset_applied are computed server-side by trigger.
-- -----------------------------------------------------------------------------
create table if not exists public.meter_events (
  id             uuid primary key default gen_random_uuid(),
  company_id     uuid not null references public.companies (id),
  vehicle_id     uuid not null,
  event_type     text not null check (event_type in ('reading', 'reset', 'replacement')),
  old_meter      numeric(12,1) check (old_meter >= 0),
  new_meter      numeric(12,1) not null check (new_meter >= 0),
  offset_applied numeric(12,1) not null default 0,
  notes          text,
  recorded_by    uuid,
  recorded_at    timestamptz not null default now(),
  created_by     uuid,
  created_at     timestamptz not null default now(),
  updated_at     timestamptz not null default now(),
  deleted_at     timestamptz,
  foreign key (vehicle_id, company_id) references public.vehicles (id, company_id)
);
create index if not exists meter_events_vehicle_idx on public.meter_events (vehicle_id, recorded_at desc);

-- -----------------------------------------------------------------------------
-- tyres — brand-neutral master tyre register
-- -----------------------------------------------------------------------------
create table if not exists public.tyres (
  id                uuid primary key default gen_random_uuid(),
  company_id        uuid not null references public.companies (id),
  serial_no         text not null check (length(trim(serial_no)) > 0),
  brand             text not null,
  pattern           text,
  size              text not null,
  compound          text,
  purchase_cost     numeric(12,2) check (purchase_cost >= 0),
  original_tread_mm numeric(5,1) check (original_tread_mm > 0),
  casing_life       text not null default 'new',
  retread_count     integer not null default 0 check (retread_count >= 0),
  status            text not null default 'stock'
                      check (status in ('stock', 'mounted', 'repair', 'retread', 'scrapped')),
  scrap_reason      text,
  site_id           uuid,
  created_by        uuid,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now(),
  deleted_at        timestamptz,
  unique (id, company_id),
  foreign key (site_id, company_id) references public.sites (id, company_id),
  constraint tyres_casing_life_matches_count check (
    (retread_count = 0 and casing_life = 'new')
    or (retread_count > 0 and casing_life = 'retread_' || retread_count)),
  constraint tyres_scrap_needs_reason check (status <> 'scrapped' or scrap_reason is not null)
);
create unique index if not exists tyres_serial_uniq
  on public.tyres (company_id, upper(serial_no)) where deleted_at is null;
create index if not exists tyres_status_idx on public.tyres (company_id, status) where deleted_at is null;
create index if not exists tyres_size_idx on public.tyres (company_id, size) where deleted_at is null;

-- -----------------------------------------------------------------------------
-- tyre_costs — every financial event per tyre (source of truth for CPK/CPH).
-- A 'purchase' row is written automatically when a tyre is created with a
-- purchase_cost.
-- -----------------------------------------------------------------------------
create table if not exists public.tyre_costs (
  id          uuid primary key default gen_random_uuid(),
  company_id  uuid not null references public.companies (id),
  tyre_id     uuid not null,
  cost_type   text not null check (cost_type in ('purchase', 'retread', 'repair', 'inspection_fee')),
  amount      numeric(12,2) not null check (amount >= 0),
  currency    text not null check (currency in ('ZAR', 'USD')),
  incurred_at timestamptz not null default now(),
  vendor      text,
  notes       text,
  created_by  uuid,
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  deleted_at  timestamptz,
  foreign key (tyre_id, company_id) references public.tyres (id, company_id)
);
create index if not exists tyre_costs_tyre_idx on public.tyre_costs (tyre_id) where deleted_at is null;

-- -----------------------------------------------------------------------------
-- rims — high-value OTR rims with NDT / crack-test compliance
-- -----------------------------------------------------------------------------
create table if not exists public.rims (
  id                   uuid primary key default gen_random_uuid(),
  company_id           uuid not null references public.companies (id),
  serial_no            text not null check (length(trim(serial_no)) > 0),
  size                 text not null,
  site_id              uuid,
  status               text not null default 'stock'
                         check (status in ('stock', 'mounted', 'repair', 'quarantine', 'scrapped')),
  last_crack_test_date date,
  next_crack_test_due  date,
  created_by           uuid,
  created_at           timestamptz not null default now(),
  updated_at           timestamptz not null default now(),
  deleted_at           timestamptz,
  unique (id, company_id),
  foreign key (site_id, company_id) references public.sites (id, company_id),
  check (next_crack_test_due is null or last_crack_test_date is null or next_crack_test_due >= last_crack_test_date)
);
create unique index if not exists rims_serial_uniq
  on public.rims (company_id, upper(serial_no)) where deleted_at is null;
create index if not exists rims_crack_test_due_idx
  on public.rims (company_id, next_crack_test_due) where deleted_at is null;

-- -----------------------------------------------------------------------------
-- fitment_history — audit log of every mount / rotation / removal.
--   action_type     how the tyre arrived at this position: 'fit' (from stock)
--                   or 'rotate_swap' (moved from another position)
--   removal_action  how it left: rotate_swap | pull_to_stock | repair |
--                   retread | scrap  (required once removed_at is set)
--   *_meter         LIFETIME meter (current_meter + meter_offset) so
--                   meter_delta is always correct across meter swaps.
-- Rows are immutable apart from closing them (removal fields) and soft delete.
-- -----------------------------------------------------------------------------
create table if not exists public.fitment_history (
  id              uuid primary key default gen_random_uuid(),
  company_id      uuid not null references public.companies (id),
  vehicle_id      uuid not null,
  position_code   text not null,
  tyre_id         uuid not null,
  rim_id          uuid,
  mounted_at      timestamptz not null default now(),
  mounted_meter   numeric(12,1) not null check (mounted_meter >= 0),
  removed_at      timestamptz,
  removed_meter   numeric(12,1),
  meter_delta     numeric(12,1) generated always as (removed_meter - mounted_meter) stored,
  removal_reason  text,
  action_type     text not null default 'fit' check (action_type in ('fit', 'rotate_swap')),
  removal_action  text check (removal_action in ('rotate_swap', 'pull_to_stock', 'repair', 'retread', 'scrap')),
  created_by      uuid,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now(),
  deleted_at      timestamptz,
  foreign key (vehicle_id, company_id) references public.vehicles (id, company_id),
  foreign key (tyre_id, company_id) references public.tyres (id, company_id),
  foreign key (rim_id, company_id) references public.rims (id, company_id),
  constraint fitment_removal_complete check (
    (removed_at is null and removed_meter is null and removal_action is null)
    or (removed_at is not null and removed_meter is not null and removal_action is not null)),
  constraint fitment_removed_after_mounted check (
    removed_at is null or (removed_at >= mounted_at and removed_meter >= mounted_meter))
);
-- One open fitment per wheel position, per tyre and per rim.
create unique index if not exists fitment_open_position_uniq
  on public.fitment_history (vehicle_id, position_code) where removed_at is null and deleted_at is null;
create unique index if not exists fitment_open_tyre_uniq
  on public.fitment_history (tyre_id) where removed_at is null and deleted_at is null;
create unique index if not exists fitment_open_rim_uniq
  on public.fitment_history (rim_id) where removed_at is null and deleted_at is null and rim_id is not null;
create index if not exists fitment_tyre_idx on public.fitment_history (tyre_id, mounted_at);
create index if not exists fitment_vehicle_idx on public.fitment_history (vehicle_id, mounted_at);

-- -----------------------------------------------------------------------------
-- inspections — header per machine check. client_uuid makes offline uploads
-- idempotent; conflict_flag is raised by trigger when two fitters record
-- different tyres on the same position on the same day.
-- meter_reading is the RAW gauge value the fitter saw.
-- -----------------------------------------------------------------------------
create table if not exists public.inspections (
  id                     uuid primary key default gen_random_uuid(),
  company_id             uuid not null references public.companies (id),
  vehicle_id             uuid not null,
  fitter_id              uuid not null references public.profiles (id),
  inspected_at           timestamptz not null default now(),
  meter_reading          numeric(12,1) check (meter_reading >= 0),
  sync_status            text not null default 'synced' check (sync_status in ('synced', 'pending', 'failed')),
  client_uuid            uuid not null,
  conflict_flag          boolean not null default false,
  edit_window_expires_at timestamptz,
  notes                  text,
  created_by             uuid,
  created_at             timestamptz not null default now(),
  updated_at             timestamptz not null default now(),
  deleted_at             timestamptz,
  unique (id, company_id),
  unique (company_id, client_uuid),
  foreign key (vehicle_id, company_id) references public.vehicles (id, company_id)
);
create index if not exists inspections_vehicle_idx on public.inspections (vehicle_id, inspected_at desc) where deleted_at is null;
create index if not exists inspections_conflict_idx on public.inspections (company_id) where conflict_flag and deleted_at is null;

-- -----------------------------------------------------------------------------
-- inspection_readings — one row per wheel position per inspection.
-- tread in mm, pressure in kPa (canonical). severity is evaluated on-device
-- (offline) by src/lib/calculations.ts.
-- -----------------------------------------------------------------------------
create table if not exists public.inspection_readings (
  id                uuid primary key default gen_random_uuid(),
  inspection_id     uuid not null,
  company_id        uuid not null references public.companies (id),
  position_code     text not null,
  tyre_id           uuid,
  tread_inner       numeric(5,1) check (tread_inner >= 0 and tread_inner < 300),
  tread_center      numeric(5,1) check (tread_center >= 0 and tread_center < 300),
  tread_outer       numeric(5,1) check (tread_outer >= 0 and tread_outer < 300),
  pressure_reading  numeric(7,1) check (pressure_reading >= 0 and pressure_reading < 2000),
  pressure_type     text not null default 'cold' check (pressure_type in ('cold', 'hot')),
  damage_code       text check (damage_code in (
                      'sidewall_cut', 'nail_puncture', 'uneven_wear', 'low_pressure',
                      'bead_damage', 'worn_out', 'tread_cut', 'separation', 'other')),
  severity          text not null default 'green' check (severity in ('green', 'amber', 'red')),
  different_tyre_mounted boolean not null default false,
  photo_url         text,
  notes             text,
  created_by        uuid,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now(),
  deleted_at        timestamptz,
  foreign key (inspection_id, company_id) references public.inspections (id, company_id),
  foreign key (tyre_id, company_id) references public.tyres (id, company_id)
);
create unique index if not exists inspection_readings_position_uniq
  on public.inspection_readings (inspection_id, position_code) where deleted_at is null;
create index if not exists inspection_readings_tyre_idx on public.inspection_readings (tyre_id) where deleted_at is null;

-- -----------------------------------------------------------------------------
-- alert_thresholds — per tyre size Green/Amber/Red rules (mm / kPa / %)
-- -----------------------------------------------------------------------------
create table if not exists public.alert_thresholds (
  id                         uuid primary key default gen_random_uuid(),
  company_id                 uuid not null references public.companies (id),
  tyre_size                  text not null,
  min_tread_amber            numeric(5,1) not null check (min_tread_amber >= 0),
  min_tread_red              numeric(5,1) not null check (min_tread_red >= 0),
  target_pressure_cold       numeric(7,1) not null check (target_pressure_cold > 0),
  pressure_tolerance_pct     numeric(5,2) not null default 10 check (pressure_tolerance_pct > 0 and pressure_tolerance_pct < 100),
  hot_pressure_allowance_pct numeric(5,2) not null default 15 check (hot_pressure_allowance_pct >= 0 and hot_pressure_allowance_pct < 100),
  created_by                 uuid,
  created_at                 timestamptz not null default now(),
  updated_at                 timestamptz not null default now(),
  deleted_at                 timestamptz,
  check (min_tread_amber > min_tread_red)
);
create unique index if not exists alert_thresholds_size_uniq
  on public.alert_thresholds (company_id, upper(tyre_size)) where deleted_at is null;

-- -----------------------------------------------------------------------------
-- audit_log — supporting table (not one of the 12 domain tables). Every UPDATE
-- on a core table is captured here with before/after JSON, giving the
-- "full edit audit trace" required by the same-shift edit window.
-- Written only by trigger; readable by admin/manager.
-- -----------------------------------------------------------------------------
create table if not exists public.audit_log (
  id          bigint generated always as identity primary key,
  company_id  uuid not null references public.companies (id),
  table_name  text not null,
  row_id      uuid not null,
  action      text not null check (action in ('UPDATE', 'SOFT_DELETE')),
  old_data    jsonb,
  new_data    jsonb,
  changed_by  uuid,
  changed_at  timestamptz not null default now()
);
create index if not exists audit_log_row_idx on public.audit_log (table_name, row_id, changed_at desc);
create index if not exists audit_log_company_idx on public.audit_log (company_id, changed_at desc);

;
-- 20261219000003_domain_logic.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0003: tenant helpers + domain triggers
-- Idempotent: safe to run more than once.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Tenant / role helpers (SECURITY DEFINER so RLS policies can call them
-- without recursing into the profiles policy).
-- -----------------------------------------------------------------------------
create or replace function app.current_company_id()
returns uuid
language sql stable security definer
set search_path = ''
as $$
  select p.company_id from public.profiles p
  where p.id = auth.uid() and p.deleted_at is null
$$;

create or replace function app.current_user_role()
returns text
language sql stable security definer
set search_path = ''
as $$
  select p.role from public.profiles p
  where p.id = auth.uid() and p.deleted_at is null
$$;

create or replace function app.has_role(variadic roles text[])
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select coalesce(app.current_user_role() = any (roles), false)
$$;

-- True for server-side contexts (service_role, postgres, SECURITY DEFINER
-- functions). False for end users coming through the API.
create or replace function app.is_trusted()
returns boolean
language sql stable
set search_path = ''
as $$
  select current_user not in ('authenticated', 'anon')
$$;

create or replace function app.vehicle_has_position(p_vehicle_id uuid, p_code text)
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.vehicles v,
         jsonb_array_elements(v.axle_config -> 'axles') axle,
         jsonb_array_elements(axle -> 'positions') pos
    where v.id = p_vehicle_id and pos ->> 'code' = p_code
  )
$$;

-- -----------------------------------------------------------------------------
-- Audit: capture every UPDATE (including soft deletes) on core tables.
-- -----------------------------------------------------------------------------
create or replace function app.audit_row_change()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_old jsonb := to_jsonb(old);
  v_new jsonb := to_jsonb(new);
begin
  if (v_old - 'updated_at') = (v_new - 'updated_at') then
    return new;  -- no-op update, nothing to record
  end if;
  insert into public.audit_log (company_id, table_name, row_id, action, old_data, new_data, changed_by)
  values (
    coalesce((v_new ->> 'company_id')::uuid, (v_new ->> 'id')::uuid),
    tg_table_name,
    (v_new ->> 'id')::uuid,
    case when old.deleted_at is null and new.deleted_at is not null then 'SOFT_DELETE' else 'UPDATE' end,
    v_old,
    v_new,
    auth.uid()
  );
  return new;
end;
$$;

create or replace function app.audit_log_is_append_only()
returns trigger
language plpgsql
as $$
begin
  raise exception 'audit_log is append-only' using errcode = 'P0001';
end;
$$;

-- -----------------------------------------------------------------------------
-- Attach the standard triggers to every core table.
-- -----------------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array[
    'companies', 'profiles', 'sites', 'vehicles', 'meter_events', 'tyres', 'tyre_costs',
    'rims', 'fitment_history', 'inspections', 'inspection_readings', 'alert_thresholds'
  ] loop
    execute format('drop trigger if exists trg_%1$s_updated_at on public.%1$I', t);
    execute format('create trigger trg_%1$s_updated_at before update on public.%1$I
                    for each row execute function app.set_updated_at()', t);

    execute format('drop trigger if exists trg_%1$s_created_by on public.%1$I', t);
    execute format('create trigger trg_%1$s_created_by before insert or update on public.%1$I
                    for each row execute function app.set_created_by()', t);

    execute format('drop trigger if exists trg_%1$s_audit on public.%1$I', t);
    execute format('create trigger trg_%1$s_audit after update on public.%1$I
                    for each row execute function app.audit_row_change()', t);

    execute format('drop trigger if exists trg_%1$s_no_hard_delete on public.%1$I', t);
    execute format('create trigger trg_%1$s_no_hard_delete before delete on public.%1$I
                    for each row execute function app.prevent_hard_delete()', t);
  end loop;
end;
$$;

drop trigger if exists trg_audit_log_append_only on public.audit_log;
create trigger trg_audit_log_append_only before update or delete on public.audit_log
  for each row execute function app.audit_log_is_append_only();

-- -----------------------------------------------------------------------------
-- profiles: auto-create from auth.users when the invite carries
-- app_metadata.company_id (app_metadata is only writable server-side).
-- -----------------------------------------------------------------------------
create or replace function app.handle_new_auth_user()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
begin
  if new.raw_app_meta_data ? 'company_id' then
    insert into public.profiles (id, company_id, full_name, email, phone, role, assigned_site_id)
    values (
      new.id,
      (new.raw_app_meta_data ->> 'company_id')::uuid,
      coalesce(new.raw_user_meta_data ->> 'full_name', ''),
      new.email,
      new.phone,
      coalesce(new.raw_app_meta_data ->> 'role', 'fitter'),
      (new.raw_app_meta_data ->> 'assigned_site_id')::uuid
    )
    on conflict (id) do nothing;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_auth_users_create_profile on auth.users;
create trigger trg_auth_users_create_profile after insert on auth.users
  for each row execute function app.handle_new_auth_user();

-- Users may edit their own name/phone/site, but never their role or tenant.
create or replace function app.guard_profile_update()
returns trigger
language plpgsql
as $$
begin
  if app.is_trusted() or app.has_role('admin') then
    return new;
  end if;
  if new.role is distinct from old.role
     or new.company_id is distinct from old.company_id
     or new.deleted_at is distinct from old.deleted_at
     or new.email is distinct from old.email then
    raise exception 'Only an admin can change role, company, email or status' using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_profiles_guard on public.profiles;
create trigger trg_profiles_guard before update on public.profiles
  for each row execute function app.guard_profile_update();

-- -----------------------------------------------------------------------------
-- vehicles: current_meter / meter_offset are owned by meter_events.
-- -----------------------------------------------------------------------------
create or replace function app.guard_vehicle_meter()
returns trigger
language plpgsql
as $$
begin
  if not app.is_trusted()
     and (new.current_meter is distinct from old.current_meter
          or new.meter_offset is distinct from old.meter_offset) then
    raise exception 'Record a meter event instead of editing the meter directly' using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_vehicles_guard_meter on public.vehicles;
create trigger trg_vehicles_guard_meter before update on public.vehicles
  for each row execute function app.guard_vehicle_meter();

-- -----------------------------------------------------------------------------
-- meter_events: compute old_meter + offset_applied server-side, reject
-- backwards readings, then roll the vehicle's meter forward.
-- -----------------------------------------------------------------------------
create or replace function app.meter_event_before_insert()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_current numeric;
begin
  select current_meter into v_current
  from public.vehicles where id = new.vehicle_id
  for update;

  if v_current is null then
    raise exception 'Vehicle % not found', new.vehicle_id using errcode = '23503';
  end if;

  new.recorded_by := coalesce(new.recorded_by, auth.uid());

  if new.event_type = 'reading' then
    new.old_meter := v_current;
    if new.new_meter < v_current then
      raise exception 'Meter reading % is lower than the current reading %. If the meter was reset or replaced, record a reset/replacement event.',
        new.new_meter, v_current using errcode = '22023';
    end if;
    new.offset_applied := 0;
  else
    -- reset / replacement: old_meter = final value on the old meter
    new.old_meter := coalesce(new.old_meter, v_current);
    if new.old_meter < v_current then
      raise exception 'Final reading on the old meter (%) cannot be lower than the last recorded reading (%)',
        new.old_meter, v_current using errcode = '22023';
    end if;
    new.offset_applied := new.old_meter - new.new_meter;
  end if;
  return new;
end;
$$;

create or replace function app.meter_event_after_insert()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
begin
  update public.vehicles
     set current_meter = new.new_meter,
         meter_offset  = meter_offset + new.offset_applied
   where id = new.vehicle_id;
  return new;
end;
$$;

drop trigger if exists trg_meter_events_before_insert on public.meter_events;
create trigger trg_meter_events_before_insert before insert on public.meter_events
  for each row execute function app.meter_event_before_insert();
drop trigger if exists trg_meter_events_after_insert on public.meter_events;
create trigger trg_meter_events_after_insert after insert on public.meter_events
  for each row execute function app.meter_event_after_insert();

-- Meter events are a ledger: only soft-delete/notes may change afterwards.
create or replace function app.guard_meter_event_update()
returns trigger
language plpgsql
as $$
begin
  if new.vehicle_id is distinct from old.vehicle_id
     or new.event_type is distinct from old.event_type
     or new.old_meter is distinct from old.old_meter
     or new.new_meter is distinct from old.new_meter
     or new.offset_applied is distinct from old.offset_applied then
    raise exception 'Meter events are immutable. Record a correcting event instead.' using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_meter_events_guard on public.meter_events;
create trigger trg_meter_events_guard before update on public.meter_events
  for each row execute function app.guard_meter_event_update();

-- -----------------------------------------------------------------------------
-- tyres: write the purchase ledger row automatically.
-- -----------------------------------------------------------------------------
create or replace function app.tyre_after_insert()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
begin
  if new.purchase_cost is not null then
    insert into public.tyre_costs (company_id, tyre_id, cost_type, amount, currency, incurred_at, notes, created_by)
    select new.company_id, new.id, 'purchase', new.purchase_cost, c.currency, new.created_at,
           'Auto-recorded from purchase_cost on receiving', new.created_by
    from public.companies c where c.id = new.company_id;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_tyres_after_insert on public.tyres;
create trigger trg_tyres_after_insert after insert on public.tyres
  for each row execute function app.tyre_after_insert();

-- tyre_costs: default the currency from the company.
create or replace function app.tyre_cost_before_insert()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
begin
  if new.currency is null then
    select currency into new.currency from public.companies where id = new.company_id;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_tyre_costs_before_insert on public.tyre_costs;
create trigger trg_tyre_costs_before_insert before insert on public.tyre_costs
  for each row execute function app.tyre_cost_before_insert();

-- -----------------------------------------------------------------------------
-- fitment_history
-- -----------------------------------------------------------------------------
create or replace function app.fitment_before_insert()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_status text;
begin
  if not app.vehicle_has_position(new.vehicle_id, new.position_code) then
    raise exception 'Position % does not exist on this vehicle''s axle layout', new.position_code using errcode = '22023';
  end if;
  select status into v_status from public.tyres where id = new.tyre_id and deleted_at is null;
  if v_status is null then
    raise exception 'Tyre % not found', new.tyre_id using errcode = '23503';
  end if;
  if v_status = 'scrapped' then
    raise exception 'A scrapped tyre cannot be fitted' using errcode = '22023';
  end if;
  return new;
end;
$$;

create or replace function app.guard_fitment_update()
returns trigger
language plpgsql
as $$
begin
  if app.is_trusted() then
    return new;
  end if;
  if new.vehicle_id is distinct from old.vehicle_id
     or new.position_code is distinct from old.position_code
     or new.tyre_id is distinct from old.tyre_id
     or new.rim_id is distinct from old.rim_id
     or new.mounted_at is distinct from old.mounted_at
     or new.mounted_meter is distinct from old.mounted_meter
     or new.action_type is distinct from old.action_type then
    raise exception 'Fitment records are immutable. Close this fitment and record a new one.' using errcode = '42501';
  end if;
  if old.removed_at is not null and not app.has_role('admin', 'manager')
     and (new.removed_at is distinct from old.removed_at
          or new.removed_meter is distinct from old.removed_meter
          or new.removal_action is distinct from old.removal_action
          or new.removal_reason is distinct from old.removal_reason) then
    raise exception 'Only a manager can correct a closed fitment' using errcode = '42501';
  end if;
  return new;
end;
$$;

-- Keep tyre + rim status in step with fitment events.
create or replace function app.fitment_sync_status()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_site uuid;
begin
  if new.deleted_at is not null then
    return new;
  end if;

  if tg_op = 'INSERT' and new.removed_at is null then
    select site_id into v_site from public.vehicles where id = new.vehicle_id;
    update public.tyres set status = 'mounted', site_id = v_site where id = new.tyre_id;
    if new.rim_id is not null then
      update public.rims set status = 'mounted', site_id = v_site where id = new.rim_id;
    end if;

  elsif new.removed_at is not null and (tg_op = 'INSERT' or old.removed_at is null) then
    if new.removal_action <> 'rotate_swap' then
      update public.tyres
         set status = case new.removal_action
                        when 'pull_to_stock' then 'stock'
                        when 'repair'        then 'repair'
                        when 'retread'       then 'retread'
                        when 'scrap'         then 'scrapped'
                      end,
             scrap_reason = case when new.removal_action = 'scrap'
                                 then coalesce(new.removal_reason, 'Not specified') else scrap_reason end
       where id = new.tyre_id
         -- only if this tyre has no other open fitment (e.g. historical back-fill)
         and not exists (select 1 from public.fitment_history f
                         where f.tyre_id = new.tyre_id and f.id <> new.id
                           and f.removed_at is null and f.deleted_at is null);
      if new.rim_id is not null then
        update public.rims set status = 'stock'
         where id = new.rim_id and status = 'mounted'
           and not exists (select 1 from public.fitment_history f
                           where f.rim_id = new.rim_id and f.id <> new.id
                             and f.removed_at is null and f.deleted_at is null);
      end if;
    end if;
  end if;
  return new;
end;
$$;

drop trigger if exists trg_fitment_before_insert on public.fitment_history;
create trigger trg_fitment_before_insert before insert on public.fitment_history
  for each row execute function app.fitment_before_insert();
drop trigger if exists trg_fitment_guard on public.fitment_history;
create trigger trg_fitment_guard before update on public.fitment_history
  for each row execute function app.guard_fitment_update();
drop trigger if exists trg_fitment_sync_status on public.fitment_history;
create trigger trg_fitment_sync_status after insert or update of removed_at on public.fitment_history
  for each row execute function app.fitment_sync_status();

-- -----------------------------------------------------------------------------
-- inspections
-- -----------------------------------------------------------------------------
create or replace function app.inspection_before_insert()
returns trigger
language plpgsql
as $$
begin
  new.fitter_id := coalesce(new.fitter_id, auth.uid());
  new.sync_status := 'synced';  -- on the server, it has by definition arrived
  if not app.is_trusted() then
    new.conflict_flag := false;  -- only the conflict trigger may raise it
  end if;
  -- Same-shift edit window: 12 hours from when the server received it.
  new.edit_window_expires_at := coalesce(new.edit_window_expires_at, now() + interval '12 hours');
  if not app.is_trusted() and not app.has_role('admin', 'manager', 'supervisor') then
    new.edit_window_expires_at := least(new.edit_window_expires_at, now() + interval '12 hours');
  end if;
  return new;
end;
$$;

create or replace function app.guard_inspection_update()
returns trigger
language plpgsql
as $$
begin
  if app.is_trusted() or app.has_role('admin', 'manager', 'supervisor') then
    return new;
  end if;
  if new.fitter_id is distinct from old.fitter_id
     or new.vehicle_id is distinct from old.vehicle_id
     or new.client_uuid is distinct from old.client_uuid
     or new.conflict_flag is distinct from old.conflict_flag
     or new.edit_window_expires_at is distinct from old.edit_window_expires_at then
    raise exception 'These inspection fields cannot be changed by a fitter' using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_inspections_before_insert on public.inspections;
create trigger trg_inspections_before_insert before insert on public.inspections
  for each row execute function app.inspection_before_insert();
drop trigger if exists trg_inspections_guard on public.inspections;
create trigger trg_inspections_guard before update on public.inspections
  for each row execute function app.guard_inspection_update();

-- -----------------------------------------------------------------------------
-- inspection_readings
--   * position must exist on the vehicle
--   * tyre_id defaults to whatever is mounted there; if the fitter recorded a
--     different tyre, different_tyre_mounted is set
--   * same-day multi-fitter conflict: if another inspection of the same machine
--     on the same (company-local) day recorded a DIFFERENT tyre on the same
--     position, flag both inspections. Never overwrite either record.
-- -----------------------------------------------------------------------------
create or replace function app.reading_before_write()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_vehicle  uuid;
  v_expected uuid;
begin
  select vehicle_id into v_vehicle from public.inspections where id = new.inspection_id;
  if not app.vehicle_has_position(v_vehicle, new.position_code) then
    raise exception 'Position % does not exist on this vehicle''s axle layout', new.position_code using errcode = '22023';
  end if;

  select f.tyre_id into v_expected
  from public.fitment_history f
  where f.vehicle_id = v_vehicle and f.position_code = new.position_code
    and f.removed_at is null and f.deleted_at is null;

  new.tyre_id := coalesce(new.tyre_id, v_expected);
  new.different_tyre_mounted := v_expected is not null and new.tyre_id is distinct from v_expected;
  return new;
end;
$$;

create or replace function app.reading_flag_conflicts()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_vehicle uuid;
  v_day     date;
  v_tz      text;
begin
  select i.vehicle_id, c.timezone, (i.inspected_at at time zone c.timezone)::date
    into v_vehicle, v_tz, v_day
  from public.inspections i
  join public.companies c on c.id = i.company_id
  where i.id = new.inspection_id;

  with clashes as (
    select distinct i2.id
    from public.inspection_readings r2
    join public.inspections i2 on i2.id = r2.inspection_id
    where i2.vehicle_id = v_vehicle
      and i2.id <> new.inspection_id
      and i2.deleted_at is null and r2.deleted_at is null
      and r2.position_code = new.position_code
      and (i2.inspected_at at time zone v_tz)::date = v_day
      and r2.tyre_id is distinct from new.tyre_id
  )
  update public.inspections
     set conflict_flag = true
   where not conflict_flag
     and (id = new.inspection_id and exists (select 1 from clashes)
          or id in (select id from clashes));
  return new;
end;
$$;

drop trigger if exists trg_readings_before_write on public.inspection_readings;
create trigger trg_readings_before_write before insert or update of position_code, tyre_id on public.inspection_readings
  for each row execute function app.reading_before_write();
drop trigger if exists trg_readings_flag_conflicts on public.inspection_readings;
create trigger trg_readings_flag_conflicts after insert or update of tyre_id on public.inspection_readings
  for each row execute function app.reading_flag_conflicts();

;
-- 20261219000004_rls_and_grants.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0004: Row-Level Security + grants
--
-- Role matrix (see PROJECT_SPEC.md):
--   admin       everything in their company, incl. company settings + users
--   manager     master data (sites, vehicles, tyres, rims, costs, thresholds) + field data
--   supervisor  vehicles/tyres/rims + all field data, no edit-window limit
--   fitter      field data: inspections (own, within edit window), readings,
--               meter events, fitment actions
-- Nobody can hard-delete. Soft delete goes through public.soft_delete_record().
-- Non-admins never see soft-deleted rows; admins can (for audit).
-- Idempotent: safe to run more than once.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- company_id defaults to the caller's tenant
-- -----------------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array[
    'sites', 'vehicles', 'meter_events', 'tyres', 'tyre_costs', 'rims',
    'fitment_history', 'inspections', 'inspection_readings', 'alert_thresholds'
  ] loop
    execute format('alter table public.%I alter column company_id set default app.current_company_id()', t);
  end loop;
end;
$$;

-- -----------------------------------------------------------------------------
-- Enable RLS everywhere + the shared tenant-read policy
-- -----------------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array[
    'companies', 'profiles', 'sites', 'vehicles', 'meter_events', 'tyres', 'tyre_costs', 'rims',
    'fitment_history', 'inspections', 'inspection_readings', 'alert_thresholds', 'audit_log'
  ] loop
    execute format('alter table public.%I enable row level security', t);
  end loop;

  foreach t in array array[
    'sites', 'vehicles', 'meter_events', 'tyres', 'tyre_costs', 'rims',
    'fitment_history', 'inspections', 'inspection_readings', 'alert_thresholds'
  ] loop
    execute format('drop policy if exists tenant_read on public.%I', t);
    execute format($p$
      create policy tenant_read on public.%I for select to authenticated
      using (
        company_id = (select app.current_company_id())
        and (deleted_at is null or (select app.has_role('admin')))
      )$p$, t);
  end loop;
end;
$$;

-- -----------------------------------------------------------------------------
-- companies
-- -----------------------------------------------------------------------------
drop policy if exists company_read on public.companies;
create policy company_read on public.companies for select to authenticated
  using (id = (select app.current_company_id()));

drop policy if exists company_admin_update on public.companies;
create policy company_admin_update on public.companies for update to authenticated
  using (id = (select app.current_company_id()) and (select app.has_role('admin')))
  with check (id = (select app.current_company_id()));

-- -----------------------------------------------------------------------------
-- profiles
-- -----------------------------------------------------------------------------
drop policy if exists profile_read on public.profiles;
create policy profile_read on public.profiles for select to authenticated
  using (
    id = (select auth.uid())
    or (company_id = (select app.current_company_id())
        and (deleted_at is null or (select app.has_role('admin'))))
  );

drop policy if exists profile_admin_insert on public.profiles;
create policy profile_admin_insert on public.profiles for insert to authenticated
  with check (company_id = (select app.current_company_id()) and (select app.has_role('admin')));

drop policy if exists profile_update on public.profiles;
create policy profile_update on public.profiles for update to authenticated
  using (
    company_id = (select app.current_company_id())
    and (id = (select auth.uid()) or (select app.has_role('admin')))
  )
  with check (company_id = (select app.current_company_id()));

-- -----------------------------------------------------------------------------
-- Master data: write policies by role
-- -----------------------------------------------------------------------------
do $$
declare
  rec record;
begin
  for rec in
    select * from (values
      ('sites',            array['admin', 'manager']),
      ('alert_thresholds', array['admin', 'manager']),
      ('tyre_costs',       array['admin', 'manager']),
      ('vehicles',         array['admin', 'manager', 'supervisor']),
      ('tyres',            array['admin', 'manager', 'supervisor']),
      ('rims',             array['admin', 'manager', 'supervisor'])
    ) as v(tbl, roles)
  loop
    execute format('drop policy if exists role_insert on public.%I', rec.tbl);
    execute format($p$
      create policy role_insert on public.%I for insert to authenticated
      with check (company_id = (select app.current_company_id()) and (select app.has_role(variadic %L::text[])))
    $p$, rec.tbl, rec.roles);

    execute format('drop policy if exists role_update on public.%I', rec.tbl);
    execute format($p$
      create policy role_update on public.%I for update to authenticated
      using (company_id = (select app.current_company_id()) and (select app.has_role(variadic %L::text[])))
      with check (company_id = (select app.current_company_id()))
    $p$, rec.tbl, rec.roles);
  end loop;
end;
$$;

-- -----------------------------------------------------------------------------
-- Field data
-- -----------------------------------------------------------------------------
-- meter_events: anyone in the company may record; only staff may annotate.
drop policy if exists member_insert on public.meter_events;
create policy member_insert on public.meter_events for insert to authenticated
  with check (company_id = (select app.current_company_id()));

drop policy if exists staff_update on public.meter_events;
create policy staff_update on public.meter_events for update to authenticated
  using (company_id = (select app.current_company_id()) and (select app.has_role('admin', 'manager', 'supervisor')))
  with check (company_id = (select app.current_company_id()));

-- fitment_history: anyone may record and close fitments (guard trigger keeps rows immutable).
drop policy if exists member_insert on public.fitment_history;
create policy member_insert on public.fitment_history for insert to authenticated
  with check (company_id = (select app.current_company_id()));

drop policy if exists member_update on public.fitment_history;
create policy member_update on public.fitment_history for update to authenticated
  using (company_id = (select app.current_company_id()))
  with check (company_id = (select app.current_company_id()));

-- inspections: fitters create their own; edit only within the same-shift window.
drop policy if exists member_insert on public.inspections;
create policy member_insert on public.inspections for insert to authenticated
  with check (
    company_id = (select app.current_company_id())
    and (fitter_id = (select auth.uid()) or (select app.has_role('admin', 'manager', 'supervisor')))
  );

drop policy if exists owner_or_staff_update on public.inspections;
create policy owner_or_staff_update on public.inspections for update to authenticated
  using (
    company_id = (select app.current_company_id())
    and (
      (select app.has_role('admin', 'manager', 'supervisor'))
      or (fitter_id = (select auth.uid()) and edit_window_expires_at > now())
    )
  )
  with check (company_id = (select app.current_company_id()));

-- inspection_readings follow their parent inspection's rules.
create or replace function app.can_write_inspection(p_inspection_id uuid)
returns boolean
language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.inspections i
    where i.id = p_inspection_id
      and i.company_id = app.current_company_id()
      and i.deleted_at is null
      and (
        app.has_role('admin', 'manager', 'supervisor')
        or (i.fitter_id = auth.uid() and i.edit_window_expires_at > now())
      )
  )
$$;

drop policy if exists inspection_writer_insert on public.inspection_readings;
create policy inspection_writer_insert on public.inspection_readings for insert to authenticated
  with check (company_id = (select app.current_company_id()) and app.can_write_inspection(inspection_id));

drop policy if exists inspection_writer_update on public.inspection_readings;
create policy inspection_writer_update on public.inspection_readings for update to authenticated
  using (company_id = (select app.current_company_id()) and app.can_write_inspection(inspection_id))
  with check (company_id = (select app.current_company_id()));

-- audit_log: read-only for admins and managers.
drop policy if exists audit_read on public.audit_log;
create policy audit_read on public.audit_log for select to authenticated
  using (company_id = (select app.current_company_id()) and (select app.has_role('admin', 'manager')));

-- -----------------------------------------------------------------------------
-- Soft delete — the only supported way to remove a record.
-- -----------------------------------------------------------------------------
create or replace function public.soft_delete_record(p_table text, p_id uuid)
returns void
language plpgsql security definer
set search_path = ''
as $$
declare
  v_company uuid := app.current_company_id();
  v_row_company uuid;
  v_allowed boolean;
begin
  if v_company is null then
    raise exception 'Not signed in to a company' using errcode = '42501';
  end if;

  if p_table not in ('sites', 'vehicles', 'meter_events', 'tyres', 'tyre_costs', 'rims',
                     'fitment_history', 'inspections', 'inspection_readings',
                     'alert_thresholds', 'profiles') then
    raise exception 'Soft delete is not supported for %', p_table using errcode = '22023';
  end if;

  execute format('select company_id from public.%I where id = $1 and deleted_at is null', p_table)
    into v_row_company using p_id;
  if v_row_company is null or v_row_company <> v_company then
    raise exception 'Record not found' using errcode = 'P0002';
  end if;

  v_allowed := case
    when p_table = 'profiles' then app.has_role('admin') and p_id <> auth.uid()
    when p_table = 'inspections' then app.can_write_inspection(p_id)
    when p_table = 'inspection_readings' then app.can_write_inspection(
      (select inspection_id from public.inspection_readings where id = p_id))
    else app.has_role('admin', 'manager')
  end;
  if not v_allowed then
    raise exception 'You do not have permission to delete this record' using errcode = '42501';
  end if;

  execute format('update public.%I set deleted_at = now() where id = $1', p_table) using p_id;

  if p_table = 'inspections' then
    update public.inspection_readings set deleted_at = now()
     where inspection_id = p_id and deleted_at is null;
  end if;
end;
$$;

-- Fitters may not soft-delete fitment rows by editing deleted_at directly.
create or replace function app.guard_fitment_soft_delete()
returns trigger
language plpgsql
as $$
begin
  if new.deleted_at is distinct from old.deleted_at
     and not app.is_trusted() and not app.has_role('admin', 'manager') then
    raise exception 'Only a manager can delete fitment records' using errcode = '42501';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_fitment_guard_soft_delete on public.fitment_history;
create trigger trg_fitment_guard_soft_delete before update on public.fitment_history
  for each row execute function app.guard_fitment_soft_delete();

-- -----------------------------------------------------------------------------
-- Grants: anon gets nothing; authenticated can never DELETE or TRUNCATE.
-- -----------------------------------------------------------------------------
do $$
declare
  t text;
begin
  foreach t in array array[
    'companies', 'profiles', 'sites', 'vehicles', 'meter_events', 'tyres', 'tyre_costs', 'rims',
    'fitment_history', 'inspections', 'inspection_readings', 'alert_thresholds', 'audit_log'
  ] loop
    execute format('revoke all on public.%I from anon', t);
    execute format('revoke delete, truncate on public.%I from authenticated', t);
    execute format('grant select on public.%I to authenticated', t);
    if t <> 'audit_log' then
      execute format('grant insert, update on public.%I to authenticated', t);
    else
      execute format('revoke insert, update on public.%I from authenticated', t);
    end if;
  end loop;
end;
$$;

grant usage on schema app to authenticated;
grant execute on all functions in schema app to authenticated;
revoke execute on function public.soft_delete_record(text, uuid) from public, anon;
grant execute on function public.soft_delete_record(text, uuid) to authenticated;

;
-- 20261219000005_storage.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0005: damage-photo storage
-- Private bucket. Object paths MUST start with the company id:
--   <company_id>/<inspection_id>/<reading_id>.webp
-- Photos are evidence: members can upload and view, nobody can overwrite or
-- delete through the API. Images are compressed on-device (max 1200px) before
-- upload, so the 2 MB limit is generous.
-- Idempotent: safe to run more than once.
-- =============================================================================

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('damage-photos', 'damage-photos', false, 2097152, array['image/jpeg', 'image/webp'])
on conflict (id) do update
  set public = excluded.public,
      file_size_limit = excluded.file_size_limit,
      allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists damage_photos_read on storage.objects;
create policy damage_photos_read on storage.objects for select to authenticated
  using (
    bucket_id = 'damage-photos'
    and (storage.foldername(name))[1] = (select app.current_company_id())::text
  );

drop policy if exists damage_photos_upload on storage.objects;
create policy damage_photos_upload on storage.objects for insert to authenticated
  with check (
    bucket_id = 'damage-photos'
    and (storage.foldername(name))[1] = (select app.current_company_id())::text
  );

;
-- 20261220000006_api.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0006: application API
--
-- The client talks to the database ONLY through the RPC functions below
-- (supabase.rpc(...) in production; the same SQL runs in the in-browser demo).
-- Reads are SECURITY INVOKER (RLS applies). Field mutations that must touch
-- rows a fitter can't edit directly (swap / rotate) are SECURITY DEFINER with
-- explicit tenant checks.
-- Idempotent: safe to run more than once.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Schema additions
-- -----------------------------------------------------------------------------
alter table public.inspection_readings add column if not exists mismatch_resolved_at timestamptz;
alter table public.inspections add column if not exists conflict_resolved_by uuid;

-- Offline mutation ledger: makes every queued upload idempotent.
create table if not exists public.sync_mutations (
  company_id  uuid not null default app.current_company_id() references public.companies (id),
  client_uuid uuid not null,
  kind        text not null,
  result      jsonb,
  created_by  uuid default auth.uid(),
  created_at  timestamptz not null default now(),
  primary key (company_id, client_uuid)
);
alter table public.sync_mutations enable row level security;
drop policy if exists tenant_rw on public.sync_mutations;
create policy tenant_rw on public.sync_mutations for all to authenticated
  using (company_id = (select app.current_company_id()))
  with check (company_id = (select app.current_company_id()));
revoke all on public.sync_mutations from anon;
revoke delete, update, truncate on public.sync_mutations from authenticated;
grant select, insert on public.sync_mutations to authenticated;

-- Every vehicle starts its meter history with an opening reading, so usage
-- "this month" / "last 90 days" can always be calculated.
create or replace function app.vehicle_opening_meter()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
begin
  insert into public.meter_events (company_id, vehicle_id, event_type, new_meter, notes, recorded_at, created_by)
  values (new.company_id, new.id, 'reading', new.current_meter, 'Opening meter', new.created_at, new.created_by);
  return new;
end;
$$;
drop trigger if exists trg_vehicles_opening_meter on public.vehicles;
create trigger trg_vehicles_opening_meter after insert on public.vehicles
  for each row execute function app.vehicle_opening_meter();

-- -----------------------------------------------------------------------------
-- Meter helpers
-- -----------------------------------------------------------------------------
-- Lifetime meter of a vehicle as at a point in time (null if no reading yet).
create or replace function app.lifetime_meter_at(p_vehicle_id uuid, p_at timestamptz)
returns numeric
language sql stable
set search_path = ''
as $$
  with ev as (
    select e.new_meter, e.recorded_at, e.created_at,
           sum(e.offset_applied) over (order by e.recorded_at, e.created_at) as cum_offset
    from public.meter_events e
    where e.vehicle_id = p_vehicle_id and e.deleted_at is null
  )
  select new_meter + cum_offset from ev
  where recorded_at <= p_at
  order by recorded_at desc, created_at desc
  limit 1
$$;

-- -----------------------------------------------------------------------------
-- Views (security_invoker: the caller's RLS applies)
-- -----------------------------------------------------------------------------
create or replace view public.v_vehicle_status with (security_invoker = true) as
with base as (
  select v.*,
         s.name as site_name,
         c.timezone,
         (now() at time zone c.timezone)::date as today,
         v.current_meter + v.meter_offset as lifetime_meter,
         (select max(i.inspected_at) from public.inspections i
           where i.vehicle_id = v.id and i.deleted_at is null) as last_inspected_at
  from public.vehicles v
  join public.sites s on s.id = v.site_id
  join public.companies c on c.id = v.company_id
)
select b.*,
       case when b.last_inspected_at is null then b.today
            else (b.last_inspected_at at time zone b.timezone)::date + b.inspection_interval_days end as next_due_date,
       case
         when b.last_inspected_at is not null and (b.last_inspected_at at time zone b.timezone)::date = b.today then 'done'
         when b.last_inspected_at is null then 'overdue'
         when (b.last_inspected_at at time zone b.timezone)::date + b.inspection_interval_days < b.today then 'overdue'
         when (b.last_inspected_at at time zone b.timezone)::date + b.inspection_interval_days = b.today then 'due_today'
         else 'upcoming'
       end as due_status
from base b;

-- Latest live reading per vehicle + position.
create or replace view public.v_latest_readings with (security_invoker = true) as
select distinct on (i.vehicle_id, r.position_code)
       i.vehicle_id, r.position_code, r.id as reading_id, r.inspection_id, r.tyre_id,
       r.tread_inner, r.tread_center, r.tread_outer,
       least(r.tread_inner, r.tread_center, r.tread_outer) as min_tread,
       r.pressure_reading, r.pressure_type, r.damage_code, r.severity,
       r.different_tyre_mounted, r.mismatch_resolved_at, r.photo_url, r.notes, i.inspected_at
from public.inspection_readings r
join public.inspections i on i.id = r.inspection_id
where r.deleted_at is null and i.deleted_at is null
order by i.vehicle_id, r.position_code, i.inspected_at desc, r.created_at desc;

-- Per-tyre money + usage rollup (CPK / CPH). Mirrors costPerUnit() in
-- src/lib/calculations.ts — the DB tests check they agree.
-- Dropped first: t.* changes shape when tyres gains a column (e.g. 0009 scrapped_at).
drop view if exists public.v_tyre_summary;
create or replace view public.v_tyre_summary with (security_invoker = true) as
select t.*,
       c.total_cost, c.currency, c.currency_count,
       u.hrs_run, u.km_run,
       case when c.currency_count <= 1 and u.hrs_run > 0 and u.km_run = 0 then round(c.total_cost / u.hrs_run, 4) end as cost_per_hour,
       case when c.currency_count <= 1 and u.km_run > 0 and u.hrs_run = 0 then round(c.total_cost / u.km_run, 4) end as cost_per_km,
       lr.min_tread as last_tread, lr.inspected_at as last_tread_at,
       cf.vehicle_id as current_vehicle_id, cf.fleet_number as current_fleet_number,
       cf.position_code as current_position, cf.mounted_at as current_mounted_at
from public.tyres t
left join lateral (
  select coalesce(sum(tc.amount), 0) as total_cost,
         count(distinct tc.currency) as currency_count,
         min(tc.currency) as currency
  from public.tyre_costs tc where tc.tyre_id = t.id and tc.deleted_at is null
) c on true
left join lateral (
  select coalesce(sum(case when v.meter_unit = 'hrs'
                      then coalesce(f.removed_meter, v.current_meter + v.meter_offset) - f.mounted_meter end), 0) as hrs_run,
         coalesce(sum(case when v.meter_unit = 'km'
                      then coalesce(f.removed_meter, v.current_meter + v.meter_offset) - f.mounted_meter end), 0) as km_run
  from public.fitment_history f
  join public.vehicles v on v.id = f.vehicle_id
  where f.tyre_id = t.id and f.deleted_at is null
) u on true
left join lateral (
  select least(r.tread_inner, r.tread_center, r.tread_outer) as min_tread, i.inspected_at
  from public.inspection_readings r join public.inspections i on i.id = r.inspection_id
  where r.tyre_id = t.id and r.deleted_at is null and i.deleted_at is null
    and least(r.tread_inner, r.tread_center, r.tread_outer) is not null
  order by i.inspected_at desc limit 1
) lr on true
left join lateral (
  select f.vehicle_id, v.fleet_number, f.position_code, f.mounted_at
  from public.fitment_history f join public.vehicles v on v.id = f.vehicle_id
  where f.tyre_id = t.id and f.removed_at is null and f.deleted_at is null
  limit 1
) cf on true;

-- Open fitments with tyre, rim and the latest reading OF THAT TYRE.
create or replace view public.v_current_fitments with (security_invoker = true) as
select f.id as fitment_id, f.vehicle_id, v.site_id, v.fleet_number, v.meter_unit, f.position_code,
       f.mounted_at, f.mounted_meter, f.action_type,
       t.id as tyre_id, t.serial_no, t.brand, t.pattern, t.size, t.original_tread_mm, t.casing_life, t.status as tyre_status,
       r.id as rim_id, r.serial_no as rim_serial, r.next_crack_test_due,
       lr.reading_id, lr.tread_inner, lr.tread_center, lr.tread_outer, lr.min_tread,
       lr.pressure_reading, lr.pressure_type, lr.damage_code, lr.severity, lr.inspected_at as last_inspected_at,
       lr.notes as last_notes
from public.fitment_history f
join public.vehicles v on v.id = f.vehicle_id
join public.tyres t on t.id = f.tyre_id
left join public.rims r on r.id = f.rim_id
left join public.v_latest_readings lr
  on lr.vehicle_id = f.vehicle_id and lr.position_code = f.position_code
 and lr.tyre_id = f.tyre_id and lr.inspected_at >= f.mounted_at
where f.removed_at is null and f.deleted_at is null and v.deleted_at is null;

grant select on public.v_vehicle_status, public.v_latest_readings, public.v_tyre_summary, public.v_current_fitments to authenticated;
revoke all on public.v_vehicle_status, public.v_latest_readings, public.v_tyre_summary, public.v_current_fitments from anon;

-- =============================================================================
-- READ API
-- =============================================================================
create or replace function public.app_bootstrap()
returns jsonb
language sql stable
set search_path = public
as $$
  select jsonb_build_object(
    'profile', (select to_jsonb(p) from profiles p where p.id = auth.uid()),
    'company', (select to_jsonb(c) from companies c where c.id = app.current_company_id()),
    'sites', coalesce((select jsonb_agg(to_jsonb(s) order by s.name) from sites s where s.deleted_at is null), '[]'::jsonb),
    'thresholds', coalesce((select jsonb_agg(to_jsonb(a) order by a.tyre_size) from alert_thresholds a where a.deleted_at is null), '[]'::jsonb),
    'server_time', now()
  )
$$;

-- Progressive site download for Fitter Mode: page through vehicles.
create or replace function public.fitter_site_snapshot(p_site_id uuid, p_offset int default 0, p_limit int default 100)
returns jsonb
language sql stable
set search_path = public
as $$
  with page as (
    select * from v_vehicle_status
    where site_id = p_site_id and deleted_at is null
    order by fleet_number
    offset p_offset limit p_limit
  )
  select jsonb_build_object(
    'site_id', p_site_id,
    'downloaded_at', now(),
    'offset', p_offset,
    'total', (select count(*) from vehicles where site_id = p_site_id and deleted_at is null),
    'vehicles', coalesce((select jsonb_agg(to_jsonb(p) order by p.fleet_number) from page p), '[]'::jsonb),
    'fitments', coalesce((select jsonb_agg(to_jsonb(f)) from v_current_fitments f
                          where f.vehicle_id in (select id from page)), '[]'::jsonb),
    -- Stock is only sent with the first page.
    'stock_tyres', case when p_offset = 0 then coalesce((
        select jsonb_agg(jsonb_build_object('id', t.id, 'serial_no', t.serial_no, 'brand', t.brand,
                                            'pattern', t.pattern, 'size', t.size, 'casing_life', t.casing_life,
                                            'original_tread_mm', t.original_tread_mm) order by t.serial_no)
        from tyres t where t.status = 'stock' and t.deleted_at is null
          and (t.site_id = p_site_id or t.site_id is null)), '[]'::jsonb) else '[]'::jsonb end
  )
$$;

-- Manager home: KPIs + raw exception rows (plain-English actions are built
-- client-side by src/lib/exceptions.ts so units follow the company's settings).
create or replace function public.manager_dashboard(p_site_id uuid default null)
returns jsonb
language plpgsql stable
set search_path = public
as $$
declare
  v_tz text := (select timezone from companies where id = app.current_company_id());
  v_month_start timestamptz := date_trunc('month', now() at time zone v_tz) at time zone v_tz;
  v_result jsonb;
begin
  with veh as (
    select * from v_vehicle_status where deleted_at is null and (p_site_id is null or site_id = p_site_id)
  ),
  fit as (
    select f.*, a.min_tread_amber, a.min_tread_red, a.target_pressure_cold,
           a.pressure_tolerance_pct, a.hot_pressure_allowance_pct
    from v_current_fitments f
    left join alert_thresholds a on upper(a.tyre_size) = upper(f.size) and a.deleted_at is null
    where f.vehicle_id in (select id from veh)
  ),
  machine_cost as (
    select veh.id, veh.meter_unit,
           veh.lifetime_meter - app.lifetime_meter_at(veh.id, v_month_start) as usage_month,
           (select sum(ts.cost_per_hour) from fit join v_tyre_summary ts on ts.id = fit.tyre_id where fit.vehicle_id = veh.id) as tyre_cph,
           (select sum(ts.cost_per_km)   from fit join v_tyre_summary ts on ts.id = fit.tyre_id where fit.vehicle_id = veh.id) as tyre_cpk
    from veh
  )
  select jsonb_build_object(
    'kpis', jsonb_build_object(
      'critical_tyres', (select count(*) from fit where severity = 'red'),
      'overdue_inspections', (select count(*) from veh where due_status = 'overdue'),
      'due_today', (select count(*) from veh where due_status = 'due_today'),
      'in_repair_retread', (select count(*) from tyres where status in ('repair', 'retread') and deleted_at is null),
      'fleet_cost_per_hour', (select round(sum(tyre_cph * usage_month) / nullif(sum(usage_month), 0), 2)
                              from machine_cost where meter_unit = 'hrs' and usage_month > 0 and tyre_cph is not null),
      'fleet_cost_per_km',   (select round(sum(tyre_cpk * usage_month) / nullif(sum(usage_month), 0), 4)
                              from machine_cost where meter_unit = 'km' and usage_month > 0 and tyre_cpk is not null),
      'hours_this_month', (select sum(usage_month) from machine_cost where meter_unit = 'hrs'),
      'km_this_month', (select sum(usage_month) from machine_cost where meter_unit = 'km')
    ),
    'readings', coalesce((select jsonb_agg(to_jsonb(fit) order by fit.fleet_number, fit.position_code)
                          from fit where fit.severity in ('amber', 'red')), '[]'::jsonb),
    'overdue', coalesce((select jsonb_agg(jsonb_build_object('vehicle_id', id, 'fleet_number', fleet_number,
                           'last_inspected_at', last_inspected_at, 'next_due_date', next_due_date, 'due_status', due_status)
                           order by next_due_date)
                         from veh where due_status in ('overdue', 'due_today')), '[]'::jsonb),
    'conflicts', coalesce((select jsonb_agg(jsonb_build_object('inspection_id', i.id, 'vehicle_id', i.vehicle_id,
                             'fleet_number', v.fleet_number, 'inspected_at', i.inspected_at, 'fitter', p.full_name))
                           from inspections i join veh v on v.id = i.vehicle_id
                           left join profiles p on p.id = i.fitter_id
                           where i.conflict_flag and i.deleted_at is null), '[]'::jsonb),
    'mismatches', coalesce((select jsonb_agg(jsonb_build_object('reading_id', r.id, 'vehicle_id', i.vehicle_id,
                              'fleet_number', v.fleet_number, 'position_code', r.position_code,
                              'recorded_serial', t.serial_no, 'recorded_tyre_id', r.tyre_id,
                              'expected_serial', f.serial_no, 'inspected_at', i.inspected_at))
                            from inspection_readings r
                            join inspections i on i.id = r.inspection_id
                            join veh v on v.id = i.vehicle_id
                            left join tyres t on t.id = r.tyre_id
                            left join v_current_fitments f on f.vehicle_id = i.vehicle_id and f.position_code = r.position_code
                            where r.different_tyre_mounted and r.mismatch_resolved_at is null
                              and r.deleted_at is null and i.deleted_at is null), '[]'::jsonb),
    'rims_due', coalesce((select jsonb_agg(jsonb_build_object('rim_id', id, 'serial_no', serial_no, 'status', status,
                            'next_crack_test_due', next_crack_test_due) order by next_crack_test_due nulls first)
                          from rims where deleted_at is null and status <> 'scrapped'
                            and (status = 'quarantine' or next_crack_test_due <= (now() at time zone v_tz)::date + 30)), '[]'::jsonb),
    'unknown_tyres', coalesce((select jsonb_agg(jsonb_build_object('tyre_id', id, 'serial_no', serial_no))
                               from tyres where brand = 'Unknown' and deleted_at is null), '[]'::jsonb)
  ) into v_result;
  return v_result;
end;
$$;

create or replace function public.vehicle_detail(p_vehicle_id uuid)
returns jsonb
language sql stable
set search_path = public
as $$
  select jsonb_build_object(
    'vehicle', (select to_jsonb(v) from v_vehicle_status v where v.id = p_vehicle_id),
    'fitments', coalesce((select jsonb_agg(to_jsonb(f)) from v_current_fitments f where f.vehicle_id = p_vehicle_id), '[]'::jsonb),
    'thresholds', coalesce((select jsonb_agg(to_jsonb(a)) from alert_thresholds a where a.deleted_at is null), '[]'::jsonb),
    'inspections', coalesce((
      select jsonb_agg(x.j order by x.inspected_at desc) from (
        select i.inspected_at, to_jsonb(i) || jsonb_build_object(
                 'fitter', p.full_name,
                 'readings', coalesce((select jsonb_agg(to_jsonb(r) order by r.position_code)
                                       from inspection_readings r where r.inspection_id = i.id and r.deleted_at is null), '[]'::jsonb)) as j
        from inspections i left join profiles p on p.id = i.fitter_id
        where i.vehicle_id = p_vehicle_id and i.deleted_at is null
        order by i.inspected_at desc limit 15) x), '[]'::jsonb),
    'meter_events', coalesce((
      select jsonb_agg(to_jsonb(e) order by e.recorded_at desc) from (
        select * from meter_events where vehicle_id = p_vehicle_id and deleted_at is null
        order by recorded_at desc limit 20) e), '[]'::jsonb)
  )
$$;

create or replace function public.tyre_lifecycle(p_tyre_id uuid)
returns jsonb
language sql stable
set search_path = public
as $$
  select jsonb_build_object(
    'tyre', (select to_jsonb(t) from v_tyre_summary t where t.id = p_tyre_id),
    'fitments', coalesce((select jsonb_agg(to_jsonb(f) || jsonb_build_object(
                                 'fleet_number', v.fleet_number, 'meter_unit', v.meter_unit,
                                 'vehicle_lifetime_meter', v.current_meter + v.meter_offset,
                                 'rim_serial', r.serial_no) order by f.mounted_at)
                          from fitment_history f join vehicles v on v.id = f.vehicle_id
                          left join rims r on r.id = f.rim_id
                          where f.tyre_id = p_tyre_id and f.deleted_at is null), '[]'::jsonb),
    'readings', coalesce((select jsonb_agg(to_jsonb(r) || jsonb_build_object(
                                 'inspected_at', i.inspected_at, 'fleet_number', v.fleet_number, 'fitter', p.full_name)
                                 order by i.inspected_at desc)
                          from inspection_readings r join inspections i on i.id = r.inspection_id
                          join vehicles v on v.id = i.vehicle_id
                          left join profiles p on p.id = i.fitter_id
                          where r.tyre_id = p_tyre_id and r.deleted_at is null and i.deleted_at is null), '[]'::jsonb),
    'costs', coalesce((select jsonb_agg(to_jsonb(c) order by c.incurred_at)
                       from tyre_costs c where c.tyre_id = p_tyre_id and c.deleted_at is null), '[]'::jsonb)
  )
$$;

create or replace function public.list_vehicles()
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(to_jsonb(v) || jsonb_build_object(
           'worst_severity', (select max(case f.severity when 'red' then 3 when 'amber' then 2 when 'green' then 1 end)
                              from v_current_fitments f where f.vehicle_id = v.id),
           'tyre_count', (select count(*) from v_current_fitments f where f.vehicle_id = v.id))
         order by v.fleet_number), '[]'::jsonb)
  from v_vehicle_status v where v.deleted_at is null
$$;

create or replace function public.list_tyres()
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(to_jsonb(t) order by t.status, t.serial_no), '[]'::jsonb)
  from v_tyre_summary t where t.deleted_at is null
$$;

create or replace function public.list_rims()
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(to_jsonb(r) || jsonb_build_object(
           'fleet_number', f.fleet_number, 'position_code', f.position_code, 'tyre_serial', f.serial_no)
         order by r.next_crack_test_due nulls first, r.serial_no), '[]'::jsonb)
  from rims r
  left join v_current_fitments f on f.rim_id = r.id
  where r.deleted_at is null
$$;

create or replace function public.list_users()
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(to_jsonb(p) order by p.full_name), '[]'::jsonb)
  from profiles p where p.company_id = app.current_company_id() and p.deleted_at is null
$$;

create or replace function public.list_audit(p_limit int default 200)
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(to_jsonb(x) order by x.changed_at desc), '[]'::jsonb) from (
    select a.*, p.full_name as changed_by_name
    from audit_log a left join profiles p on p.id = a.changed_by
    order by a.changed_at desc limit least(p_limit, 1000)) x
$$;

-- Full data export (no lock-in): every live row of every table, as JSON.
create or replace function public.export_all_data()
returns jsonb language plpgsql stable set search_path = public as $$
declare
  t text;
  v jsonb := '{}'::jsonb;
  rows jsonb;
begin
  if not app.has_role('admin', 'manager') then
    raise exception 'Only an admin or manager can export all data' using errcode = '42501';
  end if;
  foreach t in array array['companies','sites','profiles','vehicles','meter_events','tyres','tyre_costs','rims',
                           'fitment_history','inspections','inspection_readings','alert_thresholds'] loop
    execute format('select coalesce(jsonb_agg(to_jsonb(x)), ''[]''::jsonb) from public.%I x', t) into rows;
    v := v || jsonb_build_object(t, rows);
  end loop;
  return v;
end;
$$;

-- =============================================================================
-- REPORTS (raw data; projections + text are built in src/lib)
-- =============================================================================
create or replace function public.report_scrap(p_from date default null, p_to date default null)
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'tyre_id', t.id, 'serial_no', t.serial_no, 'brand', t.brand, 'pattern', t.pattern, 'size', t.size,
           'casing_life', t.casing_life, 'scrap_reason', t.scrap_reason,
           'scrapped_at', f.removed_at, 'fleet_number', v.fleet_number, 'position_code', f.position_code,
           'original_tread_mm', t.original_tread_mm, 'last_tread', t.last_tread,
           'hrs_run', t.hrs_run, 'km_run', t.km_run, 'total_cost', t.total_cost, 'currency', t.currency,
           'cost_per_hour', t.cost_per_hour, 'cost_per_km', t.cost_per_km)
         order by f.removed_at desc), '[]'::jsonb)
  from v_tyre_summary t
  left join lateral (select * from fitment_history f where f.tyre_id = t.id and f.removal_action = 'scrap'
                     and f.deleted_at is null order by f.removed_at desc limit 1) f on true
  left join vehicles v on v.id = f.vehicle_id
  where t.status = 'scrapped' and t.deleted_at is null
    and (p_from is null or f.removed_at >= p_from) and (p_to is null or f.removed_at < p_to + 1)
$$;

-- Forecast inputs: every mounted tyre with wear + machine usage rate.
create or replace function public.report_forecast()
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'tyre_id', f.tyre_id, 'serial_no', f.serial_no, 'brand', f.brand, 'size', f.size,
           'fleet_number', f.fleet_number, 'vehicle_id', f.vehicle_id, 'position_code', f.position_code, 'meter_unit', f.meter_unit,
           'original_tread_mm', f.original_tread_mm, 'current_tread', ts.last_tread, 'tread_measured_at', ts.last_tread_at,
           'min_tread_amber', a.min_tread_amber, 'min_tread_red', a.min_tread_red,
           'usage_run', case when f.meter_unit = 'hrs' then ts.hrs_run else ts.km_run end,
           'usage_at_measurement', (select app.lifetime_meter_at(f.vehicle_id, ts.last_tread_at)) - f.mounted_meter
                                   + coalesce((select sum(ff.removed_meter - ff.mounted_meter) from fitment_history ff
                                               where ff.tyre_id = f.tyre_id and ff.removed_at is not null and ff.deleted_at is null), 0),
           'daily_usage', (select round((v.lifetime_meter - app.lifetime_meter_at(v.id, now() - interval '90 days'))
                                         / 90.0, 2) from v_vehicle_status v where v.id = f.vehicle_id),
           'replacement_cost', coalesce(
              (select round(avg(tc.amount), 2) from tyre_costs tc join tyres t2 on t2.id = tc.tyre_id
               where tc.cost_type = 'purchase' and tc.deleted_at is null and upper(t2.size) = upper(f.size)
                 and tc.incurred_at > now() - interval '18 months'),
              (select purchase_cost from tyres where id = f.tyre_id)),
           'currency', (select currency from companies where id = app.current_company_id()))
         order by f.fleet_number, f.position_code), '[]'::jsonb)
  from v_current_fitments f
  join v_tyre_summary ts on ts.id = f.tyre_id
  left join alert_thresholds a on upper(a.tyre_size) = upper(f.size) and a.deleted_at is null
$$;

create or replace function public.report_brand_performance()
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(to_jsonb(x) order by x.size, x.avg_cost_per_hour nulls last), '[]'::jsonb) from (
    select brand, size, count(*) as tyres,
           count(*) filter (where status = 'scrapped') as scrapped,
           count(*) filter (where retread_count > 0) as retreaded,
           round(avg(hrs_run) filter (where hrs_run > 0), 0) as avg_hours,
           round(avg(km_run) filter (where km_run > 0), 0) as avg_km,
           round(avg(cost_per_hour), 2) as avg_cost_per_hour,
           round(avg(cost_per_km), 4) as avg_cost_per_km,
           sum(total_cost) as total_cost,
           min(currency) as currency
    from v_tyre_summary where deleted_at is null
    group by brand, size) x
$$;

create or replace function public.report_stock()
returns jsonb language sql stable set search_path = public as $$
  select jsonb_build_object(
    'tyres', coalesce((select jsonb_agg(jsonb_build_object(
               'tyre_id', id, 'serial_no', serial_no, 'brand', brand, 'pattern', pattern, 'size', size,
               'status', status, 'casing_life', casing_life, 'last_tread', last_tread,
               'original_tread_mm', original_tread_mm, 'total_cost', total_cost, 'currency', currency,
               'updated_at', updated_at) order by status, size, serial_no)
             from v_tyre_summary where status in ('stock', 'repair', 'retread') and deleted_at is null), '[]'::jsonb),
    'rims', coalesce((select jsonb_agg(jsonb_build_object(
               'rim_id', id, 'serial_no', serial_no, 'size', size, 'status', status,
               'last_crack_test_date', last_crack_test_date, 'next_crack_test_due', next_crack_test_due)
               order by status, serial_no)
             from rims where status <> 'mounted' and deleted_at is null), '[]'::jsonb)
  )
$$;

-- =============================================================================
-- FIELD MUTATIONS (offline queue -> sync_push)
-- =============================================================================
create or replace function app.assert_my_vehicle(p_vehicle_id uuid)
returns public.vehicles
language plpgsql stable security definer
set search_path = ''
as $$
declare
  v public.vehicles;
begin
  select * into v from public.vehicles
  where id = p_vehicle_id and company_id = app.current_company_id() and deleted_at is null;
  if v.id is null then
    raise exception 'Machine not found' using errcode = 'P0002';
  end if;
  return v;
end;
$$;

create or replace function app.apply_inspection(p_client_uuid uuid, p jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v vehicles := app.assert_my_vehicle((p ->> 'vehicle_id')::uuid);
  v_id uuid;
  v_meter numeric := (p ->> 'meter_reading')::numeric;
  r jsonb;
begin
  -- Record the meter first if it moved forward (never fail an inspection on it).
  if v_meter is not null and v_meter > v.current_meter then
    insert into meter_events (vehicle_id, event_type, new_meter, recorded_at, notes)
    values (v.id, 'reading', v_meter, coalesce((p ->> 'inspected_at')::timestamptz, now()), 'From inspection');
  end if;

  insert into inspections (vehicle_id, fitter_id, inspected_at, meter_reading, client_uuid, notes)
  values (v.id, auth.uid(), coalesce((p ->> 'inspected_at')::timestamptz, now()), v_meter, p_client_uuid, p ->> 'notes')
  returning id into v_id;

  for r in select * from jsonb_array_elements(coalesce(p -> 'readings', '[]'::jsonb)) loop
    insert into inspection_readings (
      id, inspection_id, position_code, tyre_id, tread_inner, tread_center, tread_outer,
      pressure_reading, pressure_type, damage_code, severity, photo_url, notes)
    values (
      coalesce((r ->> 'id')::uuid, gen_random_uuid()), v_id, r ->> 'position_code', (r ->> 'tyre_id')::uuid,
      (r ->> 'tread_inner')::numeric, (r ->> 'tread_center')::numeric, (r ->> 'tread_outer')::numeric,
      (r ->> 'pressure_reading')::numeric, coalesce(r ->> 'pressure_type', 'cold'), nullif(r ->> 'damage_code', ''),
      coalesce(r ->> 'severity', 'green'), r ->> 'photo_url', r ->> 'notes');
  end loop;

  return jsonb_build_object('inspection_id', v_id,
                            'conflict_flag', (select conflict_flag from inspections where id = v_id));
end;
$$;

create or replace function app.apply_meter(p jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v vehicles := app.assert_my_vehicle((p ->> 'vehicle_id')::uuid);
  e meter_events;
begin
  if coalesce(p ->> 'event_type', 'reading') <> 'reading' and not app.has_role('admin', 'manager', 'supervisor') then
    raise exception 'Only a supervisor can record a meter reset or replacement' using errcode = '42501';
  end if;
  insert into meter_events (vehicle_id, event_type, old_meter, new_meter, recorded_at, notes)
  values (v.id, coalesce(p ->> 'event_type', 'reading'), (p ->> 'old_meter')::numeric, (p ->> 'new_meter')::numeric,
          coalesce((p ->> 'recorded_at')::timestamptz, now()), p ->> 'notes')
  returning * into e;
  return jsonb_build_object('meter_event_id', e.id, 'offset_applied', e.offset_applied);
end;
$$;

-- Swap: physically replace the tyre on one position.
--   payload: vehicle_id, position_code, removal_action, removal_reason,
--            new_tyre_id | new_serial (+ optional new_brand/new_size), at
-- An unknown serial is registered as brand 'Unknown' and surfaces on the
-- manager's exceptions list for completion.
create or replace function app.apply_swap_tyre(p jsonb)
returns jsonb
language plpgsql security definer
set search_path = ''
as $$
declare
  v public.vehicles := app.assert_my_vehicle((p ->> 'vehicle_id')::uuid);
  v_pos text := p ->> 'position_code';
  v_at timestamptz := coalesce((p ->> 'at')::timestamptz, now());
  v_life numeric := v.current_meter + v.meter_offset;
  v_old public.fitment_history;
  v_new uuid := (p ->> 'new_tyre_id')::uuid;
  v_serial text := nullif(trim(p ->> 'new_serial'), '');
  v_new_fit uuid;
begin
  if p ->> 'removal_action' not in ('pull_to_stock', 'repair', 'retread', 'scrap') then
    raise exception 'Choose what happens to the old tyre' using errcode = '22023';
  end if;

  select * into v_old from public.fitment_history
  where vehicle_id = v.id and position_code = v_pos and removed_at is null and deleted_at is null
  for update;

  if v_new is null and v_serial is not null then
    select id into v_new from public.tyres
    where company_id = v.company_id and upper(serial_no) = upper(v_serial) and deleted_at is null;
    if v_new is null then
      insert into public.tyres (company_id, serial_no, brand, size, site_id, created_by)
      values (v.company_id, upper(v_serial), coalesce(nullif(p ->> 'new_brand', ''), 'Unknown'),
              coalesce(nullif(p ->> 'new_size', ''),
                       (select size from public.tyres where id = v_old.tyre_id), 'Unknown'),
              v.site_id, auth.uid())
      returning id into v_new;
    end if;
  end if;
  if v_new is null then
    raise exception 'Enter the serial number of the tyre being fitted' using errcode = '22023';
  end if;
  if not exists (select 1 from public.tyres where id = v_new and company_id = v.company_id) then
    raise exception 'Tyre not found' using errcode = 'P0002';
  end if;
  if v_old.tyre_id = v_new then
    raise exception 'That tyre is already fitted here' using errcode = '22023';
  end if;

  -- If the incoming tyre is still recorded as fitted somewhere else, close that first.
  update public.fitment_history
     set removed_at = greatest(v_at, mounted_at), removed_meter = greatest(
           (select current_meter + meter_offset from public.vehicles where id = fitment_history.vehicle_id), mounted_meter),
         removal_action = 'pull_to_stock', removal_reason = 'Moved to ' || v.fleet_number || ' ' || v_pos
   where tyre_id = v_new and removed_at is null and deleted_at is null;

  if v_old.id is not null then
    update public.fitment_history
       set removed_at = greatest(v_at, v_old.mounted_at), removed_meter = greatest(v_life, v_old.mounted_meter),
           removal_action = p ->> 'removal_action', removal_reason = nullif(p ->> 'removal_reason', '')
     where id = v_old.id;
  end if;

  insert into public.fitment_history (company_id, vehicle_id, position_code, tyre_id, rim_id, mounted_at, mounted_meter, action_type, created_by)
  values (v.company_id, v.id, v_pos, v_new, v_old.rim_id, greatest(v_at, coalesce(v_old.mounted_at, v_at)), v_life, 'fit', auth.uid())
  returning id into v_new_fit;

  return jsonb_build_object('fitment_id', v_new_fit, 'tyre_id', v_new, 'removed_fitment_id', v_old.id);
end;
$$;

-- Rotate between two positions on the same machine. Both histories are kept:
-- each tyre (with its rim) gets its old row closed and a new row opened.
-- One side may be empty (move a tyre to an empty position).
create or replace function app.apply_rotate(p jsonb)
returns jsonb
language plpgsql security definer
set search_path = ''
as $$
declare
  v public.vehicles := app.assert_my_vehicle((p ->> 'vehicle_id')::uuid);
  v_a text := p ->> 'position_a';
  v_b text := p ->> 'position_b';
  v_at timestamptz := coalesce((p ->> 'at')::timestamptz, now());
  v_life numeric := v.current_meter + v.meter_offset;
  fa public.fitment_history;
  fb public.fitment_history;
begin
  if v_a = v_b then
    raise exception 'Pick two different positions' using errcode = '22023';
  end if;
  if not app.vehicle_has_position(v.id, v_a) or not app.vehicle_has_position(v.id, v_b) then
    raise exception 'Position does not exist on this machine' using errcode = '22023';
  end if;
  select * into fa from public.fitment_history where vehicle_id = v.id and position_code = v_a
    and removed_at is null and deleted_at is null for update;
  select * into fb from public.fitment_history where vehicle_id = v.id and position_code = v_b
    and removed_at is null and deleted_at is null for update;
  if fa.id is null and fb.id is null then
    raise exception 'Both positions are empty' using errcode = '22023';
  end if;

  update public.fitment_history
     set removed_at = greatest(v_at, mounted_at), removed_meter = greatest(v_life, mounted_meter),
         removal_action = 'rotate_swap', removal_reason = 'Rotated ' || v_a || ' <-> ' || v_b
   where id in (fa.id, fb.id);

  if fa.id is not null then
    insert into public.fitment_history (company_id, vehicle_id, position_code, tyre_id, rim_id, mounted_at, mounted_meter, action_type, created_by)
    values (v.company_id, v.id, v_b, fa.tyre_id, fa.rim_id, greatest(v_at, fa.mounted_at), greatest(v_life, fa.mounted_meter), 'rotate_swap', auth.uid());
  end if;
  if fb.id is not null then
    insert into public.fitment_history (company_id, vehicle_id, position_code, tyre_id, rim_id, mounted_at, mounted_meter, action_type, created_by)
    values (v.company_id, v.id, v_a, fb.tyre_id, fb.rim_id, greatest(v_at, fb.mounted_at), greatest(v_life, fb.mounted_meter), 'rotate_swap', auth.uid());
  end if;
  return jsonb_build_object('rotated', jsonb_build_array(v_a, v_b));
end;
$$;

-- Single, idempotent entry point for the offline upload queue.
create or replace function public.sync_push(p_kind text, p_client_uuid uuid, p_payload jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_prev jsonb;
  v_result jsonb;
begin
  if app.current_company_id() is null then
    raise exception 'Not signed in to a company' using errcode = '42501';
  end if;
  select result into v_prev from sync_mutations
   where company_id = app.current_company_id() and client_uuid = p_client_uuid;
  if found then
    return coalesce(v_prev, '{}'::jsonb) || '{"duplicate": true}'::jsonb;
  end if;

  v_result := case p_kind
    when 'inspection' then app.apply_inspection(p_client_uuid, p_payload)
    when 'meter'      then app.apply_meter(p_payload)
    when 'swap_tyre'  then app.apply_swap_tyre(p_payload)
    when 'rotate'     then app.apply_rotate(p_payload)
  end;
  if v_result is null then
    raise exception 'Unknown upload type %', p_kind using errcode = '22023';
  end if;

  insert into sync_mutations (client_uuid, kind, result) values (p_client_uuid, p_kind, v_result);
  return v_result;
end;
$$;

-- =============================================================================
-- MANAGER MUTATIONS (online)
-- =============================================================================
create or replace function public.save_site(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v sites;
begin
  if p ? 'id' and p ->> 'id' is not null then
    update sites set name = p ->> 'name', location_code = nullif(p ->> 'location_code', '')
     where id = (p ->> 'id')::uuid returning * into v;
  else
    insert into sites (name, location_code) values (p ->> 'name', nullif(p ->> 'location_code', '')) returning * into v;
  end if;
  if v.id is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

create or replace function public.save_vehicle(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v vehicles;
begin
  if p ? 'id' and p ->> 'id' is not null then
    update vehicles set site_id = (p ->> 'site_id')::uuid, fleet_number = p ->> 'fleet_number',
           machine_type = p ->> 'machine_type', axle_config = p -> 'axle_config',
           meter_unit = coalesce(p ->> 'meter_unit', meter_unit),
           inspection_interval_days = coalesce((p ->> 'inspection_interval_days')::int, inspection_interval_days)
     where id = (p ->> 'id')::uuid returning * into v;
  else
    insert into vehicles (site_id, fleet_number, machine_type, axle_config, current_meter, meter_unit, inspection_interval_days)
    values ((p ->> 'site_id')::uuid, p ->> 'fleet_number', p ->> 'machine_type', p -> 'axle_config',
            coalesce((p ->> 'current_meter')::numeric, 0), coalesce(p ->> 'meter_unit', 'hrs'),
            coalesce((p ->> 'inspection_interval_days')::int, 7))
    returning * into v;
  end if;
  if v.id is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

create or replace function public.save_tyre(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v tyres;
begin
  if p ? 'id' and p ->> 'id' is not null then
    update tyres set serial_no = upper(p ->> 'serial_no'), brand = p ->> 'brand', pattern = nullif(p ->> 'pattern', ''),
           size = p ->> 'size', compound = nullif(p ->> 'compound', ''),
           original_tread_mm = (p ->> 'original_tread_mm')::numeric, site_id = (p ->> 'site_id')::uuid
     where id = (p ->> 'id')::uuid returning * into v;
  else
    insert into tyres (serial_no, brand, pattern, size, compound, purchase_cost, original_tread_mm, site_id)
    values (upper(p ->> 'serial_no'), p ->> 'brand', nullif(p ->> 'pattern', ''), p ->> 'size', nullif(p ->> 'compound', ''),
            (p ->> 'purchase_cost')::numeric, (p ->> 'original_tread_mm')::numeric, (p ->> 'site_id')::uuid)
    returning * into v;
  end if;
  if v.id is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

-- Stock & retread manager actions on an off-machine tyre.
create or replace function public.tyre_stock_action(
  p_tyre_id uuid, p_action text, p_amount numeric default null, p_vendor text default null,
  p_notes text default null, p_reason text default null)
returns jsonb language plpgsql set search_path = public as $$
declare t tyres;
begin
  select * into t from tyres where id = p_tyre_id and deleted_at is null;
  if t.id is null then raise exception 'Tyre not found' using errcode = 'P0002'; end if;
  if t.status = 'mounted' then raise exception 'Remove the tyre from the machine first' using errcode = '22023'; end if;

  if p_amount is not null and p_amount > 0 then
    insert into tyre_costs (tyre_id, cost_type, amount, vendor, notes)
    values (t.id, case p_action when 'return_from_retread' then 'retread' else 'repair' end, p_amount, p_vendor, p_notes);
  end if;

  case p_action
    when 'send_to_retread' then update tyres set status = 'retread' where id = t.id;
    when 'send_to_repair' then update tyres set status = 'repair' where id = t.id;
    when 'return_from_retread' then
      update tyres set status = 'stock', retread_count = t.retread_count + 1,
             casing_life = 'retread_' || (t.retread_count + 1) where id = t.id;
    when 'return_from_repair' then update tyres set status = 'stock' where id = t.id;
    when 'scrap' then
      update tyres set status = 'scrapped', scrap_reason = coalesce(nullif(p_reason, ''), 'Not specified') where id = t.id;
    else raise exception 'Unknown action %', p_action using errcode = '22023';
  end case;
  if not found then raise exception 'Not allowed' using errcode = '42501'; end if;
  return (select to_jsonb(x) from tyres x where x.id = t.id);
end;
$$;

create or replace function public.add_tyre_cost(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v tyre_costs;
begin
  insert into tyre_costs (tyre_id, cost_type, amount, vendor, notes, incurred_at)
  values ((p ->> 'tyre_id')::uuid, p ->> 'cost_type', (p ->> 'amount')::numeric, p ->> 'vendor', p ->> 'notes',
          coalesce((p ->> 'incurred_at')::timestamptz, now()))
  returning * into v;
  return to_jsonb(v);
end;
$$;

create or replace function public.save_rim(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v rims;
begin
  if p ? 'id' and p ->> 'id' is not null then
    update rims set serial_no = upper(p ->> 'serial_no'), size = p ->> 'size', site_id = (p ->> 'site_id')::uuid,
           next_crack_test_due = (p ->> 'next_crack_test_due')::date
     where id = (p ->> 'id')::uuid returning * into v;
  else
    insert into rims (serial_no, size, site_id, last_crack_test_date, next_crack_test_due)
    values (upper(p ->> 'serial_no'), p ->> 'size', (p ->> 'site_id')::uuid,
            (p ->> 'last_crack_test_date')::date, (p ->> 'next_crack_test_due')::date)
    returning * into v;
  end if;
  if v.id is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

create or replace function public.record_crack_test(p_rim_id uuid, p_tested_on date, p_passed boolean, p_next_due date default null)
returns jsonb language plpgsql set search_path = public as $$
declare v rims;
begin
  update rims
     set last_crack_test_date = p_tested_on,
         next_crack_test_due = case when p_passed then coalesce(p_next_due, p_tested_on + 365) else null end,
         status = case when not p_passed then 'quarantine'
                       when status = 'quarantine' then 'stock' else status end
   where id = p_rim_id and deleted_at is null
  returning * into v;
  if v.id is null then raise exception 'Rim not found or not allowed' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

create or replace function public.save_threshold(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v alert_thresholds;
begin
  if p ? 'id' and p ->> 'id' is not null then
    update alert_thresholds set tyre_size = p ->> 'tyre_size',
           min_tread_amber = (p ->> 'min_tread_amber')::numeric, min_tread_red = (p ->> 'min_tread_red')::numeric,
           target_pressure_cold = (p ->> 'target_pressure_cold')::numeric,
           pressure_tolerance_pct = (p ->> 'pressure_tolerance_pct')::numeric,
           hot_pressure_allowance_pct = (p ->> 'hot_pressure_allowance_pct')::numeric
     where id = (p ->> 'id')::uuid returning * into v;
  else
    insert into alert_thresholds (tyre_size, min_tread_amber, min_tread_red, target_pressure_cold, pressure_tolerance_pct, hot_pressure_allowance_pct)
    values (p ->> 'tyre_size', (p ->> 'min_tread_amber')::numeric, (p ->> 'min_tread_red')::numeric,
            (p ->> 'target_pressure_cold')::numeric, coalesce((p ->> 'pressure_tolerance_pct')::numeric, 10),
            coalesce((p ->> 'hot_pressure_allowance_pct')::numeric, 15))
    returning * into v;
  end if;
  if v.id is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

create or replace function public.save_company(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v companies;
begin
  update companies set
    name = coalesce(p ->> 'name', name),
    logo_url = case when p ? 'logo_url' then nullif(p ->> 'logo_url', '') else logo_url end,
    primary_color = coalesce(p ->> 'primary_color', primary_color),
    report_header = case when p ? 'report_header' then nullif(p ->> 'report_header', '') else report_header end,
    unit_system = coalesce(p ->> 'unit_system', unit_system),
    tread_unit = case when p ? 'tread_unit' then nullif(p ->> 'tread_unit', '') else tread_unit end,
    pressure_unit = case when p ? 'pressure_unit' then nullif(p ->> 'pressure_unit', '') else pressure_unit end,
    currency = coalesce(p ->> 'currency', currency),
    timezone = coalesce(p ->> 'timezone', timezone)
  where id = app.current_company_id()
  returning * into v;
  if v.id is null then raise exception 'Only an admin can change company settings' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

create or replace function public.save_profile(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v profiles;
begin
  update profiles set full_name = coalesce(p ->> 'full_name', full_name), phone = coalesce(p ->> 'phone', phone),
         role = coalesce(p ->> 'role', role),
         assigned_site_id = case when p ? 'assigned_site_id' then (p ->> 'assigned_site_id')::uuid else assigned_site_id end
   where id = (p ->> 'id')::uuid returning * into v;
  if v.id is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

create or replace function public.resolve_conflict(p_inspection_id uuid)
returns void language plpgsql set search_path = public as $$
begin
  if not app.has_role('admin', 'manager', 'supervisor') then
    raise exception 'Only a supervisor or manager can resolve conflicts' using errcode = '42501';
  end if;
  update inspections set conflict_flag = false, conflict_resolved_by = auth.uid() where id = p_inspection_id;
end;
$$;

-- Serial mismatch found during an inspection: accept the recorded tyre as
-- fitted (corrects the fitment history), or dismiss as a typo.
create or replace function public.resolve_mismatch(p_reading_id uuid, p_accept boolean)
returns void language plpgsql set search_path = public as $$
declare
  r record;
begin
  if not app.has_role('admin', 'manager', 'supervisor') then
    raise exception 'Only a supervisor or manager can resolve serial mismatches' using errcode = '42501';
  end if;
  select ir.*, i.vehicle_id, i.inspected_at into r
  from inspection_readings ir join inspections i on i.id = ir.inspection_id where ir.id = p_reading_id;
  if r.id is null then raise exception 'Reading not found' using errcode = 'P0002'; end if;
  if p_accept then
    perform app.apply_swap_tyre(jsonb_build_object(
      'vehicle_id', r.vehicle_id, 'position_code', r.position_code, 'new_tyre_id', r.tyre_id,
      'removal_action', 'pull_to_stock', 'removal_reason', 'Serial correction from inspection',
      'at', r.inspected_at));
  end if;
  update inspection_readings set mismatch_resolved_at = now() where id = p_reading_id;
end;
$$;

-- =============================================================================
-- BULK IMPORT (vehicles / tyres / rims) with dry-run validation preview
-- p_rows: array of objects already mapped to column names by the client.
-- p_commit = false runs every insert, reports per-row errors, then rolls back.
-- =============================================================================
create or replace function public.bulk_import(p_kind text, p_rows jsonb, p_commit boolean default false)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  r jsonb;
  i int := 0;
  results jsonb := '[]'::jsonb;
  ok_count int := 0;
  v_site uuid;
  v_err text;
begin
  if p_kind not in ('vehicles', 'tyres', 'rims') then
    raise exception 'Unknown import type %', p_kind using errcode = '22023';
  end if;
  if not app.has_role('admin', 'manager', 'supervisor') then
    raise exception 'Only a supervisor or manager can import' using errcode = '42501';
  end if;
  if jsonb_array_length(p_rows) > 5000 then
    raise exception 'Import at most 5000 rows at a time' using errcode = '22023';
  end if;

  begin
    for r in select * from jsonb_array_elements(p_rows) loop
      i := i + 1;
      v_err := null;
      v_site := null;
      if nullif(r ->> 'site', '') is not null then
        select id into v_site from sites
         where deleted_at is null and (upper(name) = upper(r ->> 'site') or upper(location_code) = upper(r ->> 'site'))
         limit 1;
        if v_site is null then v_err := 'Unknown site "' || (r ->> 'site') || '"'; end if;
      end if;

      if v_err is null then
        begin
          if p_kind = 'vehicles' then
            if v_site is null then raise exception 'Site is required'; end if;
            insert into vehicles (site_id, fleet_number, machine_type, axle_config, current_meter, meter_unit, inspection_interval_days)
            values (v_site, r ->> 'fleet_number', coalesce(nullif(r ->> 'machine_type', ''), 'Machine'), r -> 'axle_config',
                    coalesce((r ->> 'current_meter')::numeric, 0), coalesce(nullif(r ->> 'meter_unit', ''), 'hrs'),
                    coalesce((r ->> 'inspection_interval_days')::int, 7));
          elsif p_kind = 'tyres' then
            insert into tyres (serial_no, brand, pattern, size, compound, purchase_cost, original_tread_mm, site_id,
                               retread_count, casing_life)
            values (upper(r ->> 'serial_no'), r ->> 'brand', nullif(r ->> 'pattern', ''), r ->> 'size',
                    nullif(r ->> 'compound', ''), (r ->> 'purchase_cost')::numeric, (r ->> 'original_tread_mm')::numeric, v_site,
                    coalesce((r ->> 'retread_count')::int, 0),
                    case when coalesce((r ->> 'retread_count')::int, 0) = 0 then 'new'
                         else 'retread_' || (r ->> 'retread_count')::int end);
          else
            insert into rims (serial_no, size, site_id, last_crack_test_date, next_crack_test_due)
            values (upper(r ->> 'serial_no'), r ->> 'size', v_site,
                    (r ->> 'last_crack_test_date')::date, (r ->> 'next_crack_test_due')::date);
          end if;
          ok_count := ok_count + 1;
        exception when others then
          v_err := case
            when sqlstate = '23505' then 'Already exists (duplicate serial / fleet number)'
            when sqlstate = '23502' then 'Missing required value: ' || coalesce(
              substring(sqlerrm from 'column "([^"]+)"'), sqlerrm)
            when sqlstate = '23514' then 'Invalid value (' || coalesce(substring(sqlerrm from 'constraint "([^"]+)"'), sqlerrm) || ')'
            when sqlstate in ('22P02', '22007', '22008') then 'Invalid number or date'
            else sqlerrm end;
        end;
      end if;
      results := results || jsonb_build_array(jsonb_build_object('row', i, 'ok', v_err is null, 'error', v_err));
    end loop;

    if not p_commit or ok_count < i then
      raise exception using errcode = 'P0001', message = 'IMPORT_ROLLBACK';
    end if;
  exception when others then
    if sqlerrm <> 'IMPORT_ROLLBACK' then raise; end if;
    return jsonb_build_object('committed', false, 'ok', ok_count, 'total', i, 'rows', results);
  end;
  return jsonb_build_object('committed', true, 'ok', ok_count, 'total', i, 'rows', results);
end;
$$;

-- =============================================================================
-- TENANT PROVISIONING (service role only)
-- Creates the company, a first site, default thresholds and the clearly
-- marked Sample machine so new users can practise safely.
-- =============================================================================
create or replace function public.provision_company(
  p_name text, p_site_name text default 'Main Site', p_currency text default 'ZAR',
  p_unit_system text default 'metric', p_primary_color text default '#1F6FEB')
returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare
  v_company uuid;
  v_site uuid;
  v_vehicle uuid;
  n int;
begin
  if not app.is_trusted() then
    raise exception 'Tenant provisioning is server-side only' using errcode = '42501';
  end if;
  insert into public.companies (name, currency, unit_system, primary_color)
  values (p_name, p_currency, p_unit_system, p_primary_color) returning id into v_company;
  insert into public.sites (company_id, name) values (v_company, p_site_name) returning id into v_site;

  insert into public.alert_thresholds (company_id, tyre_size, min_tread_amber, min_tread_red, target_pressure_cold)
  values (v_company, '29.5R25', 12, 6, 500), (v_company, '26.5R25', 20, 10, 450), (v_company, '27.00R49', 25, 15, 700);

  insert into public.vehicles (company_id, site_id, fleet_number, machine_type, axle_config, current_meter, meter_unit, inspection_interval_days, is_sample)
  values (v_company, v_site, 'SAMPLE-01', 'Wheel Loader (Sample — safe to delete)',
    '{"version":1,"layout":"loader_4x4","axles":[
       {"index":1,"label":"Front","positions":[{"code":"FL","label":"Front Left","side":"left","slot":"single"},{"code":"FR","label":"Front Right","side":"right","slot":"single"}]},
       {"index":2,"label":"Rear","positions":[{"code":"RL","label":"Rear Left","side":"left","slot":"single"},{"code":"RR","label":"Rear Right","side":"right","slot":"single"}]}]}'::jsonb,
    1000, 'hrs', 14, true)
  returning id into v_vehicle;

  for n in 1..4 loop
    insert into public.tyres (company_id, serial_no, brand, pattern, size, original_tread_mm, site_id)
    values (v_company, 'SAMPLE-' || n, 'Sample', 'L5', '26.5R25', 82, v_site);
    insert into public.fitment_history (company_id, vehicle_id, position_code, tyre_id, mounted_meter)
    select v_company, v_vehicle, (array['FL','FR','RL','RR'])[n], id, 1000
    from public.tyres where company_id = v_company and serial_no = 'SAMPLE-' || n;
  end loop;
  return v_company;
end;
$$;
revoke execute on function public.provision_company(text, text, text, text, text) from public, anon, authenticated;

-- -----------------------------------------------------------------------------
-- Grants for the API
-- -----------------------------------------------------------------------------
grant execute on all functions in schema app to authenticated;
do $$
declare f text;
begin
  foreach f in array array[
    'app_bootstrap()', 'fitter_site_snapshot(uuid,int,int)', 'manager_dashboard(uuid)', 'vehicle_detail(uuid)',
    'tyre_lifecycle(uuid)', 'list_vehicles()', 'list_tyres()', 'list_rims()', 'list_users()', 'list_audit(int)',
    'export_all_data()', 'report_scrap(date,date)', 'report_forecast()', 'report_brand_performance()', 'report_stock()',
    'sync_push(text,uuid,jsonb)', 'save_site(jsonb)', 'save_vehicle(jsonb)', 'save_tyre(jsonb)',
    'tyre_stock_action(uuid,text,numeric,text,text,text)', 'add_tyre_cost(jsonb)', 'save_rim(jsonb)',
    'record_crack_test(uuid,date,boolean,date)', 'save_threshold(jsonb)', 'save_company(jsonb)', 'save_profile(jsonb)',
    'resolve_conflict(uuid)', 'resolve_mismatch(uuid,boolean)', 'bulk_import(text,jsonb,boolean)'
  ] loop
    execute format('revoke execute on function public.%s from public, anon', f);
    execute format('grant execute on function public.%s to authenticated', f);
  end loop;
end;
$$;

;
-- 20261220000007_edit_window.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0007: same-shift mistake fixes
-- A fitter can reopen their own uploaded inspection (by its offline client
-- UUID) and correct readings while edit_window_expires_at is in the future.
-- RLS enforces the window; every change lands in audit_log.
-- Idempotent: safe to run more than once.
-- =============================================================================

create or replace function public.my_inspection(p_client_uuid uuid)
returns jsonb
language sql stable
set search_path = public
as $$
  select to_jsonb(i) || jsonb_build_object(
           'fleet_number', v.fleet_number,
           'can_edit', (i.edit_window_expires_at > now() and i.fitter_id = auth.uid())
                       or app.has_role('admin', 'manager', 'supervisor'),
           'readings', coalesce((select jsonb_agg(to_jsonb(r) order by r.position_code)
                                 from inspection_readings r where r.inspection_id = i.id and r.deleted_at is null), '[]'::jsonb))
  from inspections i join vehicles v on v.id = i.vehicle_id
  where i.client_uuid = p_client_uuid and i.deleted_at is null
$$;

-- Correct the numbers / damage on one reading (severity is re-evaluated on device).
create or replace function public.update_reading(p_reading_id uuid, p jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v inspection_readings;
begin
  update inspection_readings set
    tread_inner = (p ->> 'tread_inner')::numeric,
    tread_center = (p ->> 'tread_center')::numeric,
    tread_outer = (p ->> 'tread_outer')::numeric,
    pressure_reading = (p ->> 'pressure_reading')::numeric,
    pressure_type = coalesce(p ->> 'pressure_type', pressure_type),
    damage_code = nullif(p ->> 'damage_code', ''),
    severity = coalesce(p ->> 'severity', severity),
    notes = p ->> 'notes'
  where id = p_reading_id
  returning * into v;
  if v.id is null then
    raise exception 'The edit window for this inspection has closed. Ask a supervisor to correct it.' using errcode = '42501';
  end if;
  return to_jsonb(v);
end;
$$;

revoke execute on function public.my_inspection(uuid) from public, anon;
grant execute on function public.my_inspection(uuid) to authenticated;
revoke execute on function public.update_reading(uuid, jsonb) from public, anon;
grant execute on function public.update_reading(uuid, jsonb) to authenticated;

;
-- 20261220000008_meter_chain_fix.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0008: meter events inserted together
-- AFTER ROW triggers fire at the END of a statement, so in a multi-row insert
-- every row saw the same "current" meter (wrong old_meter, missed backwards
-- checks). The vehicle is now rolled forward in the BEFORE trigger, so each
-- row sees the one before it. Idempotent.
-- =============================================================================

create or replace function app.meter_event_before_insert()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_current numeric;
begin
  select current_meter into v_current
  from public.vehicles where id = new.vehicle_id
  for update;

  if v_current is null then
    raise exception 'Vehicle % not found', new.vehicle_id using errcode = '23503';
  end if;

  new.recorded_by := coalesce(new.recorded_by, auth.uid());

  if new.event_type = 'reading' then
    new.old_meter := v_current;
    if new.new_meter < v_current then
      raise exception 'Meter reading % is lower than the current reading %. If the meter was reset or replaced, record a reset/replacement event.',
        new.new_meter, v_current using errcode = '22023';
    end if;
    new.offset_applied := 0;
  else
    -- reset / replacement: old_meter = final value on the old meter
    new.old_meter := coalesce(new.old_meter, v_current);
    if new.old_meter < v_current then
      raise exception 'Final reading on the old meter (%) cannot be lower than the last recorded reading (%)',
        new.old_meter, v_current using errcode = '22023';
    end if;
    new.offset_applied := new.old_meter - new.new_meter;
  end if;

  -- Roll the vehicle forward now (not in an AFTER trigger) so the next row of
  -- the same statement sees it. A failed insert rolls this back too.
  update public.vehicles
     set current_meter = new.new_meter,
         meter_offset  = meter_offset + new.offset_applied
   where id = new.vehicle_id;
  return new;
end;
$$;

drop trigger if exists trg_meter_events_after_insert on public.meter_events;

;
-- 20261220000009_history_and_manual_entry.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0009: multi-year history + manual entry
--   * back-dated entries: meter readings, inspections, fitments and purchases
--     can be recorded for a past date (paper records / previous years)
--   * office "fit tyre" / "remove tyre" with date and meter
--   * tyres.scrapped_at so scrap counts per year are exact
--   * server-side severity (mirrors src/lib/calculations.ts) for imported readings
--   * year-on-year report, paged machine history
--   * bulk import of history: meter readings, costs, fitments, readings
-- Idempotent: safe to run more than once.
-- =============================================================================

-- ---------------------------------------------------------------- helpers
-- Cumulative meter offset (resets/replacements) in force at a moment.
create or replace function app.offset_at(p_vehicle_id uuid, p_at timestamptz)
returns numeric
language sql stable
set search_path = ''
as $$
  select coalesce(sum(e.offset_applied), 0) from public.meter_events e
  where e.vehicle_id = p_vehicle_id and e.deleted_at is null and e.recorded_at <= p_at
$$;

-- Lifetime meter at a moment: the machine's displayed reading (if given) plus
-- the offset then, otherwise the last recorded reading at or before it.
create or replace function app.lifetime_from(p_vehicle_id uuid, p_at timestamptz, p_display numeric)
returns numeric
language sql stable
set search_path = ''
as $$
  select case when p_display is not null then p_display + app.offset_at(p_vehicle_id, p_at)
              else app.lifetime_meter_at(p_vehicle_id, p_at) end
$$;

-- Severity, identical to evaluateReading() in src/lib/calculations.ts
-- (tested against it in supabase/tests/history.test.ts).
create or replace function app.evaluate_severity(
  p_size text, p_inner numeric, p_center numeric, p_outer numeric,
  p_pressure numeric, p_type text, p_damage text)
returns text
language plpgsql stable
set search_path = ''
as $$
declare
  t public.alert_thresholds;
  v_min numeric := least(p_inner, p_center, p_outer);  -- least() ignores nulls
  v_rank int := 1;
  v_cold numeric;
  v_dev numeric;
begin
  select * into t from public.alert_thresholds
   where upper(tyre_size) = upper(p_size) and deleted_at is null
     and company_id = app.current_company_id()
   limit 1;
  if t.id is not null then
    if v_min is not null then
      v_rank := greatest(v_rank, case when v_min <= t.min_tread_red then 3 when v_min <= t.min_tread_amber then 2 else 1 end);
    end if;
    if p_pressure is not null and t.target_pressure_cold > 0 then
      v_cold := case when p_type = 'hot' then p_pressure / (1 + t.hot_pressure_allowance_pct / 100) else p_pressure end;
      v_dev := abs((v_cold - t.target_pressure_cold) / t.target_pressure_cold * 100);
      v_rank := greatest(v_rank, case when v_dev <= t.pressure_tolerance_pct + 1e-9 then 1
                                      when v_dev <= t.pressure_tolerance_pct * 2 + 1e-9 then 2 else 3 end);
    end if;
  end if;
  if p_damage in ('sidewall_cut', 'bead_damage', 'separation', 'worn_out') then v_rank := 3;
  elsif p_damage is not null and p_damage <> '' then v_rank := greatest(v_rank, 2);
  end if;
  return case v_rank when 3 then 'red' when 2 then 'amber' else 'green' end;
end;
$$;

-- ---------------------------------------------------------------- back-dated meter readings
-- A reading dated before the machine's latest meter event is history: it must
-- fit between its neighbours and does not move the machine's current meter.
create or replace function app.meter_event_before_insert()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_current numeric;
  v_last    timestamptz;
  v_prev    numeric;
  v_next    public.meter_events;
  v_upper   numeric;
begin
  select current_meter into v_current
  from public.vehicles where id = new.vehicle_id
  for update;

  if v_current is null then
    raise exception 'Vehicle % not found', new.vehicle_id using errcode = '23503';
  end if;

  new.recorded_by := coalesce(new.recorded_by, auth.uid());
  new.recorded_at := coalesce(new.recorded_at, now());

  select max(recorded_at) into v_last
  from public.meter_events where vehicle_id = new.vehicle_id and deleted_at is null;

  if v_last is not null and new.recorded_at < v_last then
    if new.event_type <> 'reading' then
      raise exception 'A meter reset or replacement must be the latest meter event (it is dated before %)', v_last::date
        using errcode = '22023';
    end if;
    select e.new_meter into v_prev from public.meter_events e
     where e.vehicle_id = new.vehicle_id and e.deleted_at is null and e.recorded_at <= new.recorded_at
     order by e.recorded_at desc, e.created_at desc limit 1;
    select * into v_next from public.meter_events e
     where e.vehicle_id = new.vehicle_id and e.deleted_at is null and e.recorded_at > new.recorded_at
     order by e.recorded_at, e.created_at limit 1;
    -- After a reset the next event's old_meter is the last value on the old meter.
    v_upper := case when v_next.event_type = 'reading' then v_next.new_meter else v_next.old_meter end;
    if new.new_meter < coalesce(v_prev, 0) or new.new_meter > v_upper then
      raise exception 'A reading of % on % does not fit between the readings before (%) and after (%) that date',
        new.new_meter, new.recorded_at::date, coalesce(v_prev::text, 'none'), v_upper using errcode = '22023';
    end if;
    new.old_meter := coalesce(v_prev, new.new_meter);
    new.offset_applied := 0;
    return new;  -- history only: the machine's current meter is unchanged
  end if;

  if new.event_type = 'reading' then
    new.old_meter := v_current;
    if new.new_meter < v_current then
      raise exception 'Meter reading % is lower than the current reading %. If the meter was reset or replaced, record a reset/replacement event.',
        new.new_meter, v_current using errcode = '22023';
    end if;
    new.offset_applied := 0;
  else
    new.old_meter := coalesce(new.old_meter, v_current);
    if new.old_meter < v_current then
      raise exception 'Final reading on the old meter (%) cannot be lower than the last recorded reading (%)',
        new.old_meter, v_current using errcode = '22023';
    end if;
    new.offset_applied := new.old_meter - new.new_meter;
  end if;

  update public.vehicles
     set current_meter = new.new_meter,
         meter_offset  = meter_offset + new.offset_applied
   where id = new.vehicle_id;
  return new;
end;
$$;

-- ---------------------------------------------------------------- date-aware readings
-- The expected tyre is the one fitted at the inspection's date, not today.
create or replace function app.reading_before_write()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_vehicle  uuid;
  v_at       timestamptz;
  v_expected uuid;
begin
  select vehicle_id, inspected_at into v_vehicle, v_at from public.inspections where id = new.inspection_id;
  if not app.vehicle_has_position(v_vehicle, new.position_code) then
    raise exception 'Position % does not exist on this vehicle''s axle layout', new.position_code using errcode = '22023';
  end if;

  select f.tyre_id into v_expected
  from public.fitment_history f
  where f.vehicle_id = v_vehicle and f.position_code = new.position_code and f.deleted_at is null
    and f.mounted_at <= v_at and (f.removed_at is null or f.removed_at > v_at)
  order by f.mounted_at desc
  limit 1;

  new.tyre_id := coalesce(new.tyre_id, v_expected);
  new.different_tyre_mounted := v_expected is not null and new.tyre_id is distinct from v_expected;
  return new;
end;
$$;

-- ---------------------------------------------------------------- scrapped_at
alter table public.tyres add column if not exists scrapped_at timestamptz;

update public.tyres t
   set scrapped_at = coalesce(
         (select max(f.removed_at) from public.fitment_history f
           where f.tyre_id = t.id and f.removal_action = 'scrap' and f.deleted_at is null),
         t.updated_at)
 where t.status = 'scrapped' and t.scrapped_at is null;

create or replace function app.tyre_scrapped_at()
returns trigger
language plpgsql
as $$
begin
  if new.status = 'scrapped' and old.status is distinct from 'scrapped' then
    new.scrapped_at := coalesce(nullif(current_setting('app.scrapped_at', true), '')::timestamptz, now());
  elsif new.status <> 'scrapped' then
    new.scrapped_at := null;
  end if;
  return new;
end;
$$;
drop trigger if exists trg_tyres_scrapped_at on public.tyres;
create trigger trg_tyres_scrapped_at before update of status on public.tyres
  for each row execute function app.tyre_scrapped_at();

-- Fitment closure passes its own (possibly back-dated) removal date through.
create or replace function app.fitment_sync_status()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
declare
  v_site uuid;
begin
  if new.deleted_at is not null then
    return new;
  end if;

  if tg_op = 'INSERT' and new.removed_at is null then
    select site_id into v_site from public.vehicles where id = new.vehicle_id;
    update public.tyres set status = 'mounted', site_id = v_site where id = new.tyre_id;
    if new.rim_id is not null then
      update public.rims set status = 'mounted', site_id = v_site where id = new.rim_id;
    end if;

  elsif new.removed_at is not null and (tg_op = 'INSERT' or old.removed_at is null) then
    if new.removal_action <> 'rotate_swap' then
      perform set_config('app.scrapped_at', new.removed_at::text, true);
      update public.tyres
         set status = case new.removal_action
                        when 'pull_to_stock' then 'stock'
                        when 'repair'        then 'repair'
                        when 'retread'       then 'retread'
                        when 'scrap'         then 'scrapped'
                      end,
             scrap_reason = case when new.removal_action = 'scrap'
                                 then coalesce(new.removal_reason, 'Not specified') else scrap_reason end
       where id = new.tyre_id
         and not exists (select 1 from public.fitment_history f
                         where f.tyre_id = new.tyre_id and f.id <> new.id
                           and f.removed_at is null and f.deleted_at is null)
         -- a back-filled closure older than the tyre's later history doesn't change today's status
         and not exists (select 1 from public.fitment_history f
                         where f.tyre_id = new.tyre_id and f.id <> new.id
                           and f.mounted_at > new.removed_at and f.deleted_at is null);
      perform set_config('app.scrapped_at', '', true);
      if new.rim_id is not null then
        update public.rims set status = 'stock'
         where id = new.rim_id and status = 'mounted'
           and not exists (select 1 from public.fitment_history f
                           where f.rim_id = new.rim_id and f.id <> new.id
                             and f.removed_at is null and f.deleted_at is null);
      end if;
    end if;
  end if;
  return new;
end;
$$;

-- ---------------------------------------------------------------- purchase date
create or replace function app.tyre_after_insert()
returns trigger
language plpgsql security definer
set search_path = ''
as $$
begin
  if new.purchase_cost is not null then
    insert into public.tyre_costs (company_id, tyre_id, cost_type, amount, currency, incurred_at, notes, created_by)
    select new.company_id, new.id, 'purchase', new.purchase_cost, c.currency,
           coalesce(nullif(current_setting('app.purchased_at', true), '')::timestamptz, new.created_at),
           'Auto-recorded from purchase_cost on receiving', new.created_by
    from public.companies c where c.id = new.company_id;
  end if;
  return new;
end;
$$;

create or replace function public.save_tyre(p jsonb)
returns jsonb language plpgsql set search_path = public as $$
declare v tyres;
begin
  if p ? 'id' and p ->> 'id' is not null then
    update tyres set serial_no = upper(p ->> 'serial_no'), brand = p ->> 'brand', pattern = nullif(p ->> 'pattern', ''),
           size = p ->> 'size', compound = nullif(p ->> 'compound', ''),
           original_tread_mm = (p ->> 'original_tread_mm')::numeric, site_id = (p ->> 'site_id')::uuid
     where id = (p ->> 'id')::uuid returning * into v;
  else
    if (p ->> 'purchased_at')::date > current_date then
      raise exception 'The purchase date cannot be in the future' using errcode = '22023';
    end if;
    perform set_config('app.purchased_at', coalesce((p ->> 'purchased_at')::date::text || ' 12:00', ''), true);
    insert into tyres (serial_no, brand, pattern, size, compound, purchase_cost, original_tread_mm, site_id,
                       retread_count, casing_life)
    values (upper(p ->> 'serial_no'), p ->> 'brand', nullif(p ->> 'pattern', ''), p ->> 'size', nullif(p ->> 'compound', ''),
            (p ->> 'purchase_cost')::numeric, (p ->> 'original_tread_mm')::numeric, (p ->> 'site_id')::uuid,
            coalesce((p ->> 'retread_count')::int, 0),
            case when coalesce((p ->> 'retread_count')::int, 0) = 0 then 'new' else 'retread_' || (p ->> 'retread_count')::int end)
    returning * into v;
    perform set_config('app.purchased_at', '', true);
  end if;
  if v.id is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  return to_jsonb(v);
end;
$$;

-- ---------------------------------------------------------------- office fit / remove
create or replace function app.office_vehicle(p_vehicle_id uuid)
returns public.vehicles
language plpgsql stable security definer
set search_path = ''
as $$
declare v public.vehicles;
begin
  if not app.has_role('admin', 'manager', 'supervisor') then
    raise exception 'Only a supervisor or manager can change fitments from the office' using errcode = '42501';
  end if;
  select * into v from public.vehicles
   where id = p_vehicle_id and company_id = app.current_company_id() and deleted_at is null;
  if v.id is null then
    raise exception 'Machine not found' using errcode = 'P0002';
  end if;
  return v;
end;
$$;

-- Fit a tyre (and optionally a rim) to an EMPTY position, on any date.
create or replace function public.fit_tyre(p jsonb)
returns jsonb
language plpgsql security definer
set search_path = ''
as $$
declare
  v      public.vehicles := app.office_vehicle((p ->> 'vehicle_id')::uuid);
  v_pos  text := p ->> 'position_code';
  v_at   timestamptz := coalesce((p ->> 'at')::timestamptz, now());
  v_tyre public.tyres;
  v_rim  public.rims;
  v_life numeric;
  v_id   uuid;
  v_busy text;
begin
  if v_at > now() + interval '1 hour' then
    raise exception 'The fitting date cannot be in the future' using errcode = '22023';
  end if;
  if not app.vehicle_has_position(v.id, v_pos) then
    raise exception 'Position % does not exist on %', v_pos, v.fleet_number using errcode = '22023';
  end if;
  select * into v_tyre from public.tyres
   where id = (p ->> 'tyre_id')::uuid and company_id = v.company_id and deleted_at is null;
  if v_tyre.id is null then raise exception 'Tyre not found' using errcode = 'P0002'; end if;

  select ve.fleet_number || ' ' || f.position_code into v_busy
    from public.fitment_history f join public.vehicles ve on ve.id = f.vehicle_id
   where f.tyre_id = v_tyre.id and f.removed_at is null and f.deleted_at is null;
  if v_busy is not null then
    raise exception 'Tyre % is fitted on %. Remove it there first.', v_tyre.serial_no, v_busy using errcode = '22023';
  end if;
  if exists (select 1 from public.fitment_history where vehicle_id = v.id and position_code = v_pos
               and removed_at is null and deleted_at is null) then
    raise exception 'Position % already has a tyre. Remove it first, or use a swap.', v_pos using errcode = '22023';
  end if;
  if exists (select 1 from public.fitment_history where deleted_at is null and removed_at > v_at
               and ((vehicle_id = v.id and position_code = v_pos) or tyre_id = v_tyre.id)) then
    raise exception 'That date overlaps existing history for this position or tyre. Pick a later date.' using errcode = '22023';
  end if;

  if nullif(p ->> 'rim_id', '') is not null then
    select * into v_rim from public.rims
     where id = (p ->> 'rim_id')::uuid and company_id = v.company_id and deleted_at is null;
    if v_rim.id is null then raise exception 'Rim not found' using errcode = 'P0002'; end if;
    if v_rim.status in ('quarantine', 'scrapped') then
      raise exception 'Rim % is %: it cannot be fitted', v_rim.serial_no, v_rim.status using errcode = '22023';
    end if;
    if exists (select 1 from public.fitment_history where rim_id = v_rim.id and removed_at is null and deleted_at is null) then
      raise exception 'Rim % is already on a machine', v_rim.serial_no using errcode = '22023';
    end if;
  end if;

  v_life := app.lifetime_from(v.id, v_at, (p ->> 'meter')::numeric);
  if v_life is null then
    raise exception 'Enter the machine''s meter reading on that date' using errcode = '22023';
  end if;

  insert into public.fitment_history (company_id, vehicle_id, position_code, tyre_id, rim_id, mounted_at, mounted_meter, action_type, created_by)
  values (v.company_id, v.id, v_pos, v_tyre.id, v_rim.id, v_at, v_life, 'fit', auth.uid())
  returning id into v_id;
  return jsonb_build_object('fitment_id', v_id);
end;
$$;

-- Take a tyre off (no replacement), on any date after it was fitted.
create or replace function public.remove_tyre(p jsonb)
returns jsonb
language plpgsql security definer
set search_path = ''
as $$
declare
  v      public.vehicles := app.office_vehicle((p ->> 'vehicle_id')::uuid);
  v_at   timestamptz := coalesce((p ->> 'at')::timestamptz, now());
  v_act  text := p ->> 'removal_action';
  f      public.fitment_history;
  v_life numeric;
begin
  if v_act not in ('pull_to_stock', 'repair', 'retread', 'scrap') then
    raise exception 'Choose what happens to the tyre' using errcode = '22023';
  end if;
  if v_act = 'scrap' and nullif(trim(p ->> 'removal_reason'), '') is null then
    raise exception 'Give a scrap reason' using errcode = '22023';
  end if;
  if v_at > now() + interval '1 hour' then
    raise exception 'The removal date cannot be in the future' using errcode = '22023';
  end if;
  select * into f from public.fitment_history
   where vehicle_id = v.id and position_code = p ->> 'position_code' and removed_at is null and deleted_at is null
   for update;
  if f.id is null then raise exception 'No tyre is fitted at %', p ->> 'position_code' using errcode = 'P0002'; end if;
  if v_at < f.mounted_at then
    raise exception 'The removal date is before the tyre was fitted (%)', f.mounted_at::date using errcode = '22023';
  end if;
  v_life := coalesce(app.lifetime_from(v.id, v_at, (p ->> 'meter')::numeric), f.mounted_meter);
  if v_life < f.mounted_meter then
    raise exception 'The meter at removal (%) is lower than when the tyre was fitted (%)', v_life, f.mounted_meter using errcode = '22023';
  end if;
  update public.fitment_history
     set removed_at = v_at, removed_meter = v_life, removal_action = v_act,
         removal_reason = nullif(trim(p ->> 'removal_reason'), '')
   where id = f.id;
  return jsonb_build_object('fitment_id', f.id);
end;
$$;

-- ---------------------------------------------------------------- paged machine history
create or replace function public.vehicle_history(p_vehicle_id uuid, p_before timestamptz default null, p_limit int default 25)
returns jsonb
language sql stable
set search_path = public
as $$
  select jsonb_build_object(
    'inspections', coalesce((
      select jsonb_agg(x.j order by x.inspected_at desc) from (
        select i.inspected_at, to_jsonb(i) || jsonb_build_object(
                 'fitter', p.full_name,
                 'readings', coalesce((select jsonb_agg(to_jsonb(r) order by r.position_code)
                                       from inspection_readings r where r.inspection_id = i.id and r.deleted_at is null), '[]'::jsonb)) as j
        from inspections i left join profiles p on p.id = i.fitter_id
        where i.vehicle_id = p_vehicle_id and i.deleted_at is null
          and (p_before is null or i.inspected_at < p_before)
        order by i.inspected_at desc limit least(p_limit, 200)) x), '[]'::jsonb),
    'meter_events', coalesce((
      select jsonb_agg(to_jsonb(e) order by e.recorded_at desc) from (
        select * from meter_events where vehicle_id = p_vehicle_id and deleted_at is null
          and (p_before is null or recorded_at < p_before)
        order by recorded_at desc limit least(p_limit, 200)) e), '[]'::jsonb),
    'fitments', coalesce((
      select jsonb_agg(to_jsonb(f) || jsonb_build_object('serial_no', t.serial_no, 'brand', t.brand, 'size', t.size)
                       order by f.mounted_at desc)
      from fitment_history f join tyres t on t.id = f.tyre_id
      where f.vehicle_id = p_vehicle_id and f.deleted_at is null), '[]'::jsonb)
  )
$$;

-- Lifetime meter at a moment, spread evenly between the readings either side
-- (readings are sparse: a gap across New Year is split between the years).
create or replace function app.lifetime_meter_interp(p_vehicle_id uuid, p_at timestamptz)
returns numeric
language sql stable
set search_path = ''
as $$
  with ev as (
    select e.recorded_at, e.created_at,
           e.new_meter + sum(e.offset_applied) over (order by e.recorded_at, e.created_at) as life
    from public.meter_events e
    where e.vehicle_id = p_vehicle_id and e.deleted_at is null
  ),
  a as (select * from ev where recorded_at <= p_at order by recorded_at desc, created_at desc limit 1),
  b as (select * from ev where recorded_at > p_at order by recorded_at, created_at limit 1)
  select case
           when a.life is null then null
           when b.life is null or b.recorded_at = a.recorded_at then a.life
           else a.life + (b.life - a.life) * extract(epoch from p_at - a.recorded_at)
                                          / extract(epoch from b.recorded_at - a.recorded_at)
         end
  from (select 1) one left join a on true left join b on true
$$;

-- Meter run between two moments (lifetime units). Before a machine's first
-- reading nothing is counted.
create or replace function app.usage_between(p_vehicle_id uuid, p_from timestamptz, p_to timestamptz)
returns numeric
language sql stable
set search_path = ''
as $$
  select round(greatest(0,
           coalesce(app.lifetime_meter_interp(p_vehicle_id, least(p_to, now())), 0)
         - coalesce(app.lifetime_meter_interp(p_vehicle_id, p_from),
                    (select app.lifetime_meter_at(p_vehicle_id, min(e.recorded_at)) from public.meter_events e
                      where e.vehicle_id = p_vehicle_id and e.deleted_at is null
                        and e.recorded_at >= p_from and e.recorded_at < p_to),
                    app.lifetime_meter_interp(p_vehicle_id, least(p_to, now())), 0)))
$$;

-- ---------------------------------------------------------------- year on year
create or replace function public.report_yearly(p_years int default 10)
returns jsonb
language sql stable
set search_path = public
as $$
  with tz as (select timezone from companies where id = app.current_company_id()),
  yrs as (
    select generate_series(
      greatest(extract(year from now())::int - least(p_years, 30) + 1,
               coalesce((select extract(year from min(x))::int from (
                  select min(incurred_at) x from tyre_costs where deleted_at is null
                  union all select min(inspected_at) from inspections where deleted_at is null
                  union all select min(mounted_at) from fitment_history where deleted_at is null) m), extract(year from now())::int)),
      extract(year from now())::int) as y
  ),
  b as (
    select y,
           (make_date(y, 1, 1)::timestamp at time zone (select timezone from tz)) as t0,
           (make_date(y + 1, 1, 1)::timestamp at time zone (select timezone from tz)) as t1
    from yrs
  )
  select coalesce(jsonb_agg(jsonb_build_object(
    'year', b.y,
    'tyres_bought', (select count(*) from tyre_costs c where c.deleted_at is null and c.cost_type = 'purchase'
                       and c.incurred_at >= b.t0 and c.incurred_at < b.t1),
    'spend_purchase', (select coalesce(sum(amount), 0) from tyre_costs c where c.deleted_at is null and c.cost_type = 'purchase'
                         and c.incurred_at >= b.t0 and c.incurred_at < b.t1),
    'spend_retread', (select coalesce(sum(amount), 0) from tyre_costs c where c.deleted_at is null and c.cost_type = 'retread'
                        and c.incurred_at >= b.t0 and c.incurred_at < b.t1),
    'spend_repair', (select coalesce(sum(amount), 0) from tyre_costs c where c.deleted_at is null and c.cost_type in ('repair', 'inspection_fee')
                       and c.incurred_at >= b.t0 and c.incurred_at < b.t1),
    'tyres_scrapped', (select count(*) from tyres t where t.deleted_at is null and t.status = 'scrapped'
                         and t.scrapped_at >= b.t0 and t.scrapped_at < b.t1),
    'avg_hours_at_scrap', (select round(avg(s.hrs_run)) from v_tyre_summary s where s.status = 'scrapped' and s.deleted_at is null
                             and s.hrs_run > 0 and exists (select 1 from tyres t where t.id = s.id and t.scrapped_at >= b.t0 and t.scrapped_at < b.t1)),
    'machine_hours', (select coalesce(sum(app.usage_between(v.id, b.t0, b.t1)), 0) from vehicles v
                      where v.deleted_at is null and v.meter_unit = 'hrs'),
    'machine_km', (select coalesce(sum(app.usage_between(v.id, b.t0, b.t1)), 0) from vehicles v
                   where v.deleted_at is null and v.meter_unit = 'km'),
    'inspections', (select count(*) from inspections i where i.deleted_at is null and i.inspected_at >= b.t0 and i.inspected_at < b.t1),
    'red_findings', (select count(*) from inspection_readings r join inspections i on i.id = r.inspection_id
                       where r.deleted_at is null and i.deleted_at is null and r.severity = 'red'
                         and i.inspected_at >= b.t0 and i.inspected_at < b.t1),
    'currency', (select currency from companies where id = app.current_company_id())
  ) order by b.y), '[]'::jsonb)
  from b
$$;

-- Scrap report: use the exact scrap date.
create or replace function public.report_scrap(p_from date default null, p_to date default null)
returns jsonb language sql stable set search_path = public as $$
  select coalesce(jsonb_agg(jsonb_build_object(
           'tyre_id', t.id, 'serial_no', t.serial_no, 'brand', t.brand, 'pattern', t.pattern, 'size', t.size,
           'casing_life', t.casing_life, 'scrap_reason', t.scrap_reason,
           'scrapped_at', tt.scrapped_at, 'fleet_number', v.fleet_number, 'position_code', f.position_code,
           'original_tread_mm', t.original_tread_mm, 'last_tread', t.last_tread,
           'hrs_run', t.hrs_run, 'km_run', t.km_run, 'total_cost', t.total_cost, 'currency', t.currency,
           'cost_per_hour', t.cost_per_hour, 'cost_per_km', t.cost_per_km)
         order by tt.scrapped_at desc nulls last), '[]'::jsonb)
  from v_tyre_summary t
  join tyres tt on tt.id = t.id
  left join lateral (select * from fitment_history f where f.tyre_id = t.id and f.removal_action = 'scrap'
                     and f.deleted_at is null order by f.removed_at desc limit 1) f on true
  left join vehicles v on v.id = f.vehicle_id
  where t.status = 'scrapped' and t.deleted_at is null
    and (p_from is null or tt.scrapped_at >= p_from) and (p_to is null or tt.scrapped_at < p_to + 1)
$$;

-- ---------------------------------------------------------------- history import
-- Adds kinds: meter, costs, fitments, readings (all may be back-dated).
-- Numbers are canonical: tread in mm, pressure in kPa (the app converts on upload).
create or replace function public.bulk_import(p_kind text, p_rows jsonb, p_commit boolean default false)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  r jsonb;
  i int := 0;
  results jsonb := '[]'::jsonb;
  ok_count int := 0;
  v_site uuid;
  v_err text;
  v_vehicle vehicles;
  v_tyre tyres;
  v_rim uuid;
  v_at timestamptz;
  v_off timestamptz;
  v_insp uuid;
  v_size text;
begin
  if p_kind not in ('vehicles', 'tyres', 'rims', 'meter', 'costs', 'fitments', 'readings') then
    raise exception 'Unknown import type %', p_kind using errcode = '22023';
  end if;
  if not app.has_role('admin', 'manager', 'supervisor') then
    raise exception 'Only a supervisor or manager can import' using errcode = '42501';
  end if;
  if p_kind = 'costs' and not app.has_role('admin', 'manager') then
    raise exception 'Only a manager can import costs' using errcode = '42501';
  end if;
  if jsonb_array_length(p_rows) > 5000 then
    raise exception 'Import at most 5000 rows at a time' using errcode = '22023';
  end if;

  begin
    for r in select * from jsonb_array_elements(p_rows) loop
      i := i + 1;
      v_err := null;
      v_site := null;
      v_vehicle := null;
      v_tyre := null;
      if nullif(r ->> 'site', '') is not null then
        select id into v_site from sites
         where deleted_at is null and (upper(name) = upper(r ->> 'site') or upper(location_code) = upper(r ->> 'site'))
         limit 1;
        if v_site is null then v_err := 'Unknown site "' || (r ->> 'site') || '"'; end if;
      end if;
      if v_err is null and p_kind in ('meter', 'fitments', 'readings') then
        select * into v_vehicle from vehicles where deleted_at is null and upper(fleet_number) = upper(trim(r ->> 'fleet_number'));
        if v_vehicle.id is null then v_err := 'Unknown machine "' || coalesce(r ->> 'fleet_number', '') || '"'; end if;
      end if;
      if v_err is null and (p_kind in ('costs', 'fitments') or (p_kind = 'readings' and nullif(r ->> 'serial_no', '') is not null)) then
        select * into v_tyre from tyres where deleted_at is null and upper(serial_no) = upper(trim(r ->> 'serial_no'));
        if v_tyre.id is null then v_err := 'Unknown tyre serial "' || coalesce(r ->> 'serial_no', '') || '"'; end if;
      end if;

      if v_err is null then
        begin
          if p_kind = 'vehicles' then
            if v_site is null then raise exception 'Site is required'; end if;
            insert into vehicles (site_id, fleet_number, machine_type, axle_config, current_meter, meter_unit, inspection_interval_days)
            values (v_site, r ->> 'fleet_number', coalesce(nullif(r ->> 'machine_type', ''), 'Machine'), r -> 'axle_config',
                    coalesce((r ->> 'current_meter')::numeric, 0), coalesce(nullif(r ->> 'meter_unit', ''), 'hrs'),
                    coalesce((r ->> 'inspection_interval_days')::int, 7));

          elsif p_kind = 'tyres' then
            perform set_config('app.purchased_at', coalesce(nullif(r ->> 'purchased_at', '')::date::text || ' 12:00', ''), true);
            insert into tyres (serial_no, brand, pattern, size, compound, purchase_cost, original_tread_mm, site_id,
                               retread_count, casing_life)
            values (upper(r ->> 'serial_no'), r ->> 'brand', nullif(r ->> 'pattern', ''), r ->> 'size',
                    nullif(r ->> 'compound', ''), (r ->> 'purchase_cost')::numeric, (r ->> 'original_tread_mm')::numeric, v_site,
                    coalesce((r ->> 'retread_count')::int, 0),
                    case when coalesce((r ->> 'retread_count')::int, 0) = 0 then 'new'
                         else 'retread_' || (r ->> 'retread_count')::int end);
            perform set_config('app.purchased_at', '', true);

          elsif p_kind = 'rims' then
            insert into rims (serial_no, size, site_id, last_crack_test_date, next_crack_test_due)
            values (upper(r ->> 'serial_no'), r ->> 'size', v_site,
                    (r ->> 'last_crack_test_date')::date, (r ->> 'next_crack_test_due')::date);

          elsif p_kind = 'meter' then
            v_at := (r ->> 'date')::date + interval '12 hours';
            insert into meter_events (vehicle_id, event_type, new_meter, recorded_at, notes)
            values (v_vehicle.id, 'reading', (r ->> 'meter_reading')::numeric, v_at, coalesce(nullif(r ->> 'notes', ''), 'Imported'));

          elsif p_kind = 'costs' then
            insert into tyre_costs (tyre_id, cost_type, amount, incurred_at, vendor, notes)
            values (v_tyre.id, coalesce(nullif(r ->> 'cost_type', ''), 'repair'), (r ->> 'amount')::numeric,
                    (r ->> 'date')::date + interval '12 hours', nullif(r ->> 'vendor', ''), nullif(r ->> 'notes', ''));

          elsif p_kind = 'fitments' then
            v_at := (r ->> 'mounted_at')::date + interval '12 hours';
            v_off := nullif(r ->> 'removed_at', '')::date + interval '12 hours';
            v_rim := null;
            if nullif(r ->> 'rim_serial', '') is not null then
              select id into v_rim from rims where deleted_at is null and upper(serial_no) = upper(trim(r ->> 'rim_serial'));
              if v_rim is null then raise exception 'Unknown rim serial "%"', r ->> 'rim_serial'; end if;
            end if;
            insert into fitment_history (vehicle_id, position_code, tyre_id, rim_id, mounted_at, mounted_meter,
                                         removed_at, removed_meter, removal_action, removal_reason, action_type)
            values (v_vehicle.id, upper(trim(r ->> 'position_code')), v_tyre.id, v_rim, v_at,
                    coalesce(app.lifetime_from(v_vehicle.id, v_at, nullif(r ->> 'mounted_meter', '')::numeric), 0),
                    v_off,
                    case when v_off is not null then
                      coalesce(app.lifetime_from(v_vehicle.id, v_off, nullif(r ->> 'removed_meter', '')::numeric), 0) end,
                    case when v_off is not null then coalesce(nullif(r ->> 'removal_action', ''), 'pull_to_stock') end,
                    nullif(r ->> 'removal_reason', ''), 'fit');

          else -- readings: one inspection per machine per date
            v_at := (r ->> 'date')::date + interval '12 hours';
            select id into v_insp from inspections
             where vehicle_id = v_vehicle.id and inspected_at = v_at and deleted_at is null limit 1;
            if v_insp is null then
              insert into inspections (vehicle_id, inspected_at, meter_reading, client_uuid, notes)
              values (v_vehicle.id, v_at, nullif(r ->> 'meter_reading', '')::numeric, gen_random_uuid(), 'Imported')
              returning id into v_insp;
            end if;
            v_size := coalesce(v_tyre.size, (
              select t.size from fitment_history f join tyres t on t.id = f.tyre_id
               where f.vehicle_id = v_vehicle.id and f.position_code = upper(trim(r ->> 'position_code')) and f.deleted_at is null
                 and f.mounted_at <= v_at and (f.removed_at is null or f.removed_at > v_at)
               order by f.mounted_at desc limit 1));
            insert into inspection_readings (inspection_id, position_code, tyre_id, tread_inner, tread_center, tread_outer,
                                             pressure_reading, pressure_type, damage_code, severity, notes)
            values (v_insp, upper(trim(r ->> 'position_code')), v_tyre.id,
                    nullif(r ->> 'tread_inner_mm', '')::numeric, nullif(r ->> 'tread_center_mm', '')::numeric, nullif(r ->> 'tread_outer_mm', '')::numeric,
                    nullif(r ->> 'pressure_kpa', '')::numeric, coalesce(nullif(lower(r ->> 'pressure_type'), ''), 'cold'),
                    nullif(lower(r ->> 'damage_code'), ''),
                    app.evaluate_severity(v_size, nullif(r ->> 'tread_inner_mm', '')::numeric, nullif(r ->> 'tread_center_mm', '')::numeric,
                                          nullif(r ->> 'tread_outer_mm', '')::numeric, nullif(r ->> 'pressure_kpa', '')::numeric,
                                          coalesce(nullif(lower(r ->> 'pressure_type'), ''), 'cold'), nullif(lower(r ->> 'damage_code'), '')),
                    nullif(r ->> 'notes', ''));
          end if;
          ok_count := ok_count + 1;
        exception when others then
          v_err := case
            when sqlstate = '23505' then 'Already exists (duplicate serial / fleet number / overlapping fitment)'
            when sqlstate = '23502' then 'Missing required value: ' || coalesce(
              substring(sqlerrm from 'column "([^"]+)"'), sqlerrm)
            when sqlstate = '23514' then 'Invalid value (' || coalesce(substring(sqlerrm from 'constraint "([^"]+)"'), sqlerrm) || ')'
            when sqlstate in ('22P02', '22007', '22008') then 'Invalid number or date'
            else sqlerrm end;
        end;
      end if;
      results := results || jsonb_build_array(jsonb_build_object('row', i, 'ok', v_err is null, 'error', v_err));
    end loop;

    if not p_commit or ok_count < i then
      raise exception using errcode = 'P0001', message = 'IMPORT_ROLLBACK';
    end if;
  exception when others then
    if sqlerrm <> 'IMPORT_ROLLBACK' then raise; end if;
    return jsonb_build_object('committed', false, 'ok', ok_count, 'total', i, 'rows', results);
  end;
  return jsonb_build_object('committed', true, 'ok', ok_count, 'total', i, 'rows', results);
end;
$$;

-- ---------------------------------------------------------------- indexes for years of data
create index if not exists tyre_costs_company_date_idx on public.tyre_costs (company_id, incurred_at) where deleted_at is null;
create index if not exists inspections_company_date_idx on public.inspections (company_id, inspected_at) where deleted_at is null;
create index if not exists inspection_readings_inspection_idx on public.inspection_readings (inspection_id) where deleted_at is null;
create index if not exists fitment_rim_open_idx on public.fitment_history (rim_id) where removed_at is null and deleted_at is null;
create index if not exists tyres_scrapped_idx on public.tyres (company_id, scrapped_at) where status = 'scrapped' and deleted_at is null;

-- ---------------------------------------------------------------- grants
do $$
declare f text;
begin
  foreach f in array array[
    'public.fit_tyre(jsonb)', 'public.remove_tyre(jsonb)', 'public.vehicle_history(uuid, timestamptz, int)',
    'public.report_yearly(int)', 'public.report_scrap(date, date)', 'public.bulk_import(text, jsonb, boolean)',
    'public.save_tyre(jsonb)'] loop
    execute format('revoke execute on function %s from public, anon', f);
    execute format('grant execute on function %s to authenticated', f);
  end loop;
end $$;

-- ---------------------------------------------------------------- back-dated inspections
-- An inspection typed in later (paper sheet) only moves the meter when it is
-- the newest meter information for the machine.
create or replace function app.apply_inspection(p_client_uuid uuid, p jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v vehicles := app.assert_my_vehicle((p ->> 'vehicle_id')::uuid);
  v_id uuid;
  v_meter numeric := (p ->> 'meter_reading')::numeric;
  v_at timestamptz := coalesce((p ->> 'inspected_at')::timestamptz, now());
  r jsonb;
begin
  if v_at > now() + interval '1 hour' then
    raise exception 'The inspection date cannot be in the future' using errcode = '22023';
  end if;
  if v_meter is not null and v_meter > v.current_meter
     and v_at >= coalesce((select max(recorded_at) from meter_events where vehicle_id = v.id and deleted_at is null), '-infinity') then
    insert into meter_events (vehicle_id, event_type, new_meter, recorded_at, notes)
    values (v.id, 'reading', v_meter, v_at, 'From inspection');
  end if;

  insert into inspections (vehicle_id, fitter_id, inspected_at, meter_reading, client_uuid, notes)
  values (v.id, auth.uid(), v_at, v_meter, p_client_uuid, p ->> 'notes')
  returning id into v_id;

  for r in select * from jsonb_array_elements(coalesce(p -> 'readings', '[]'::jsonb)) loop
    insert into inspection_readings (
      id, inspection_id, position_code, tyre_id, tread_inner, tread_center, tread_outer,
      pressure_reading, pressure_type, damage_code, severity, photo_url, notes)
    values (
      coalesce((r ->> 'id')::uuid, gen_random_uuid()), v_id, r ->> 'position_code', (r ->> 'tyre_id')::uuid,
      (r ->> 'tread_inner')::numeric, (r ->> 'tread_center')::numeric, (r ->> 'tread_outer')::numeric,
      (r ->> 'pressure_reading')::numeric, coalesce(r ->> 'pressure_type', 'cold'), nullif(r ->> 'damage_code', ''),
      coalesce(r ->> 'severity', 'green'), r ->> 'photo_url', r ->> 'notes');
  end loop;

  return jsonb_build_object('inspection_id', v_id,
                            'conflict_flag', (select conflict_flag from inspections where id = v_id));
end;
$$;

;
-- 20261220000010_action_items.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0010: manual action items
--   * fitters report a problem from the field (offline queue, optional photo)
--   * supervisors / managers add actions in the office, with a due date
--   * both appear on the Action List until someone marks them done
-- Writes only through the functions below (RLS allows tenant reads only).
-- Idempotent: safe to run more than once.
-- =============================================================================

create table if not exists public.action_items (
  id            uuid primary key default gen_random_uuid(),
  company_id    uuid not null default app.current_company_id() references public.companies (id),
  site_id       uuid references public.sites (id),
  vehicle_id    uuid references public.vehicles (id),
  position_code text,
  note          text not null check (length(trim(note)) between 1 and 1000),
  urgency       text not null default 'amber' check (urgency in ('red', 'amber', 'info')),
  due_date      date,
  photo_url     text,
  source        text not null default 'office' check (source in ('fitter', 'office')),
  done_at       timestamptz,
  done_by       uuid references public.profiles (id),
  done_note     text,
  created_by    uuid references public.profiles (id),
  created_at    timestamptz not null default now(),
  updated_at    timestamptz not null default now(),
  deleted_at    timestamptz
);

create index if not exists action_items_open_idx on public.action_items (company_id, created_at desc)
  where done_at is null and deleted_at is null;
create index if not exists action_items_vehicle_idx on public.action_items (vehicle_id, created_at desc) where deleted_at is null;

alter table public.action_items enable row level security;
drop policy if exists tenant_read on public.action_items;
create policy tenant_read on public.action_items for select to authenticated
  using (company_id = (select app.current_company_id()) and (deleted_at is null or (select app.has_role('admin'))));
grant select on public.action_items to authenticated;
revoke all on public.action_items from anon;

drop trigger if exists trg_action_items_updated_at on public.action_items;
create trigger trg_action_items_updated_at before update on public.action_items
  for each row execute function app.set_updated_at();
drop trigger if exists trg_action_items_created_by on public.action_items;
create trigger trg_action_items_created_by before insert or update on public.action_items
  for each row execute function app.set_created_by();
drop trigger if exists trg_action_items_audit on public.action_items;
create trigger trg_action_items_audit after update on public.action_items
  for each row execute function app.audit_row_change();
drop trigger if exists trg_action_items_no_hard_delete on public.action_items;
create trigger trg_action_items_no_hard_delete before delete on public.action_items
  for each row execute function app.prevent_hard_delete();

-- ---------------------------------------------------------------- write
create or replace function app.insert_action(p jsonb, p_source text, p_id uuid default null)
returns jsonb
language plpgsql security definer
set search_path = ''
as $$
declare
  v_company uuid := app.current_company_id();
  v public.vehicles;
  v_site uuid := nullif(p ->> 'site_id', '')::uuid;
  v_pos text := nullif(upper(trim(p ->> 'position_code')), '');
  v_id uuid;
begin
  if v_company is null then
    raise exception 'Not signed in to a company' using errcode = '42501';
  end if;
  if nullif(trim(p ->> 'note'), '') is null then
    raise exception 'Describe the problem' using errcode = '22023';
  end if;
  if nullif(p ->> 'vehicle_id', '') is not null then
    select * into v from public.vehicles
     where id = (p ->> 'vehicle_id')::uuid and company_id = v_company and deleted_at is null;
    if v.id is null then raise exception 'Machine not found' using errcode = 'P0002'; end if;
    v_site := v.site_id;
    if v_pos is not null and not app.vehicle_has_position(v.id, v_pos) then
      raise exception 'Position % does not exist on %', v_pos, v.fleet_number using errcode = '22023';
    end if;
  elsif v_pos is not null then
    raise exception 'Pick the machine for that position' using errcode = '22023';
  end if;
  if v_site is not null and not exists (select 1 from public.sites where id = v_site and company_id = v_company) then
    raise exception 'Site not found' using errcode = 'P0002';
  end if;

  insert into public.action_items (id, company_id, site_id, vehicle_id, position_code, note, urgency, due_date, photo_url, source, created_by)
  values (coalesce(p_id, gen_random_uuid()), v_company, v_site, v.id, v_pos, trim(p ->> 'note'),
          coalesce(nullif(p ->> 'urgency', ''), 'amber'), nullif(p ->> 'due_date', '')::date,
          nullif(p ->> 'photo_url', ''), p_source, auth.uid())
  returning id into v_id;
  return jsonb_build_object('action_id', v_id);
end;
$$;

-- From the field (via sync_push, idempotent by client uuid). Any role.
create or replace function app.apply_report(p_client_uuid uuid, p jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
begin
  return app.insert_action(p, 'fitter', p_client_uuid);
end;
$$;

-- From the office: supervisor and up.
create or replace function public.add_action(p jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
begin
  if not app.has_role('admin', 'manager', 'supervisor') then
    raise exception 'Only a supervisor or manager can add actions' using errcode = '42501';
  end if;
  return app.insert_action(p, 'office');
end;
$$;

-- Mark done (or re-open with p_done = false). Supervisor and up.
create or replace function public.complete_action(p_id uuid, p_note text default null, p_done boolean default true)
returns jsonb
language plpgsql security definer
set search_path = ''
as $$
declare r public.action_items;
begin
  if not app.has_role('admin', 'manager', 'supervisor') then
    raise exception 'Only a supervisor or manager can close actions' using errcode = '42501';
  end if;
  update public.action_items
     set done_at = case when p_done then now() end,
         done_by = case when p_done then auth.uid() end,
         done_note = case when p_done then nullif(trim(p_note), '') end
   where id = p_id and company_id = app.current_company_id() and deleted_at is null
  returning * into r;
  if r.id is null then raise exception 'Action not found' using errcode = 'P0002'; end if;
  return to_jsonb(r);
end;
$$;

-- ---------------------------------------------------------------- read
create or replace function public.list_actions(p_site_id uuid default null, p_open boolean default true, p_vehicle_id uuid default null)
returns jsonb
language sql stable
set search_path = public
as $$
  select coalesce(jsonb_agg(to_jsonb(a) || jsonb_build_object(
           'fleet_number', v.fleet_number,
           'created_by_name', pc.full_name,
           'done_by_name', pd.full_name)
         order by a.done_at desc nulls first,
                  case a.urgency when 'red' then 0 when 'amber' then 1 else 2 end,
                  a.due_date nulls last, a.created_at desc), '[]'::jsonb)
  from action_items a
  left join vehicles v on v.id = a.vehicle_id
  left join profiles pc on pc.id = a.created_by
  left join profiles pd on pd.id = a.done_by
  where a.deleted_at is null
    and (p_open is null or (a.done_at is null) = p_open)
    and (p_site_id is null or a.site_id = p_site_id or a.site_id is null)
    and (p_vehicle_id is null or a.vehicle_id = p_vehicle_id)
    and (coalesce(p_open, false) or a.done_at > now() - interval '400 days')
$$;

-- ---------------------------------------------------------------- sync_push: + 'report'
create or replace function public.sync_push(p_kind text, p_client_uuid uuid, p_payload jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_prev jsonb;
  v_result jsonb;
begin
  if app.current_company_id() is null then
    raise exception 'Not signed in to a company' using errcode = '42501';
  end if;
  select result into v_prev from sync_mutations
   where company_id = app.current_company_id() and client_uuid = p_client_uuid;
  if found then
    return coalesce(v_prev, '{}'::jsonb) || '{"duplicate": true}'::jsonb;
  end if;

  v_result := case p_kind
    when 'inspection' then app.apply_inspection(p_client_uuid, p_payload)
    when 'meter'      then app.apply_meter(p_payload)
    when 'swap_tyre'  then app.apply_swap_tyre(p_payload)
    when 'rotate'     then app.apply_rotate(p_payload)
    when 'report'     then app.apply_report(p_client_uuid, p_payload)
  end;
  if v_result is null then
    raise exception 'Unknown upload type %', p_kind using errcode = '22023';
  end if;

  insert into sync_mutations (client_uuid, kind, result) values (p_client_uuid, p_kind, v_result);
  return v_result;
end;
$$;

-- ---------------------------------------------------------------- grants
do $$
declare f text;
begin
  foreach f in array array[
    'public.add_action(jsonb)', 'public.complete_action(uuid, text, boolean)',
    'public.list_actions(uuid, boolean, uuid)', 'public.sync_push(text, uuid, jsonb)'] loop
    execute format('revoke execute on function %s from public, anon', f);
    execute format('grant execute on function %s to authenticated', f);
  end loop;
end $$;

;
-- 20261221000011_feedback.sql
-- =============================================================================
-- OTR Tyre & Rim Platform — Migration 0011: in-app feedback (trials and beyond)
--   * anyone signed in can send feedback from any screen; fitters' feedback
--     goes through the offline queue (sync_push kind 'feedback')
--   * the company's admins and managers read it in Settings → Feedback
--   * Bralune reads every company's feedback in app.feedback_inbox (Studio / SQL)
-- Writes only through the functions below (RLS allows reads to admin/manager).
-- Idempotent: safe to run more than once.
-- =============================================================================

create table if not exists public.feedback (
  id          uuid primary key default gen_random_uuid(),
  company_id  uuid not null default app.current_company_id() references public.companies (id),
  kind        text not null default 'idea' check (kind in ('problem', 'idea', 'praise', 'question')),
  message     text not null check (length(trim(message)) between 1 and 4000),
  page        text,
  device      text,
  created_by  uuid references public.profiles (id),
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now(),
  deleted_at  timestamptz
);

create index if not exists feedback_company_idx on public.feedback (company_id, created_at desc) where deleted_at is null;

alter table public.feedback enable row level security;
drop policy if exists tenant_read on public.feedback;
create policy tenant_read on public.feedback for select to authenticated
  using (company_id = (select app.current_company_id()) and deleted_at is null and (select app.has_role('admin', 'manager')));
grant select on public.feedback to authenticated;
revoke all on public.feedback from anon;

drop trigger if exists trg_feedback_updated_at on public.feedback;
create trigger trg_feedback_updated_at before update on public.feedback
  for each row execute function app.set_updated_at();
drop trigger if exists trg_feedback_created_by on public.feedback;
create trigger trg_feedback_created_by before insert or update on public.feedback
  for each row execute function app.set_created_by();
drop trigger if exists trg_feedback_no_hard_delete on public.feedback;
create trigger trg_feedback_no_hard_delete before delete on public.feedback
  for each row execute function app.prevent_hard_delete();

-- ---------------------------------------------------------------- write
create or replace function app.insert_feedback(p jsonb, p_id uuid default null)
returns jsonb
language plpgsql security definer
set search_path = ''
as $$
declare
  v_company uuid := app.current_company_id();
  v_kind text := coalesce(nullif(p ->> 'kind', ''), 'idea');
  v_id uuid;
begin
  if v_company is null then
    raise exception 'Not signed in to a company' using errcode = '42501';
  end if;
  if nullif(trim(p ->> 'message'), '') is null then
    raise exception 'Write a few words first' using errcode = '22023';
  end if;
  if v_kind not in ('problem', 'idea', 'praise', 'question') then
    v_kind := 'idea';
  end if;
  insert into public.feedback (id, company_id, kind, message, page, device, created_by, created_at)
  values (coalesce(p_id, gen_random_uuid()), v_company, v_kind, left(trim(p ->> 'message'), 4000),
          left(nullif(p ->> 'page', ''), 300), left(nullif(p ->> 'device', ''), 300), auth.uid(),
          -- Queued offline feedback keeps the time it was written (never in the future).
          least(coalesce(nullif(p ->> 'written_at', '')::timestamptz, now()), now()))
  returning id into v_id;
  return jsonb_build_object('feedback_id', v_id);
end;
$$;

-- From the field (via sync_push, idempotent by client uuid). Any role.
create or replace function app.apply_feedback(p_client_uuid uuid, p jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
begin
  return app.insert_feedback(p, p_client_uuid);
end;
$$;

-- Online, from any screen. Any role.
create or replace function public.send_feedback(p jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
begin
  return app.insert_feedback(p);
end;
$$;

-- ---------------------------------------------------------------- read
create or replace function public.list_feedback()
returns jsonb
language plpgsql stable
set search_path = public
as $$
begin
  if not app.has_role('admin', 'manager') then
    raise exception 'Only an admin or manager can read feedback' using errcode = '42501';
  end if;
  return (
    select coalesce(jsonb_agg(jsonb_build_object(
             'id', f.id, 'kind', f.kind, 'message', f.message, 'page', f.page, 'device', f.device,
             'created_at', f.created_at, 'created_by_name', p.full_name, 'created_by_role', p.role)
           order by f.created_at desc), '[]'::jsonb)
    from feedback f
    left join profiles p on p.id = f.created_by
    where f.deleted_at is null
  );
end;
$$;

-- Every company's feedback in one place, for the platform owner (service role / Studio only).
create or replace view app.feedback_inbox as
  select f.created_at, c.name as company, p.full_name as person, p.role, f.kind, f.message, f.page, f.device, f.id
  from public.feedback f
  join public.companies c on c.id = f.company_id
  left join public.profiles p on p.id = f.created_by
  where f.deleted_at is null
  order by f.created_at desc;
revoke all on app.feedback_inbox from public;

-- ---------------------------------------------------------------- sync_push: + 'feedback'
create or replace function public.sync_push(p_kind text, p_client_uuid uuid, p_payload jsonb)
returns jsonb
language plpgsql
set search_path = public
as $$
declare
  v_prev jsonb;
  v_result jsonb;
begin
  if app.current_company_id() is null then
    raise exception 'Not signed in to a company' using errcode = '42501';
  end if;
  select result into v_prev from sync_mutations
   where company_id = app.current_company_id() and client_uuid = p_client_uuid;
  if found then
    return coalesce(v_prev, '{}'::jsonb) || '{"duplicate": true}'::jsonb;
  end if;

  v_result := case p_kind
    when 'inspection' then app.apply_inspection(p_client_uuid, p_payload)
    when 'meter'      then app.apply_meter(p_payload)
    when 'swap_tyre'  then app.apply_swap_tyre(p_payload)
    when 'rotate'     then app.apply_rotate(p_payload)
    when 'report'     then app.apply_report(p_client_uuid, p_payload)
    when 'feedback'   then app.apply_feedback(p_client_uuid, p_payload)
  end;
  if v_result is null then
    raise exception 'Unknown upload type %', p_kind using errcode = '22023';
  end if;

  insert into sync_mutations (client_uuid, kind, result) values (p_client_uuid, p_kind, v_result);
  return v_result;
end;
$$;

-- ---------------------------------------------------------------- grants
do $$
declare f text;
begin
  foreach f in array array[
    'public.send_feedback(jsonb)', 'public.list_feedback()', 'public.sync_push(text, uuid, jsonb)'] loop
    execute format('revoke execute on function %s from public, anon', f);
    execute format('grant execute on function %s to authenticated', f);
  end loop;
end $$;

;
-- =============================================================================
-- OTR Tyre & Rim Platform — demo seed (local development only)
--
-- 1 company · 1 site · 4 machines (1 Sample) · 25 tyres · 15 rims
-- + thresholds, fitment history, meter events (incl. an hour-meter
--   replacement), tyre cost ledger and inspections.
--
-- Demo logins (password for all: Demo-OTR-2026!)
--   admin@demo.otr.local       admin
--   manager@demo.otr.local     manager
--   supervisor@demo.otr.local  supervisor
--   fitter@demo.otr.local      fitter
--
-- Units: tread mm, pressure kPa, meters in the machine's unit (hrs here).
-- Fitment meters are LIFETIME values (raw meter + meter_offset).
-- Safe to re-run: exits early if the demo company already exists.
-- =============================================================================

do $seed$
declare
  c_company  constant uuid := 'a0000000-0000-4000-8000-000000000001';
  c_site     constant uuid := 'b0000000-0000-4000-8000-000000000001';
  c_admin    constant uuid := 'f0000000-0000-4000-8000-000000000001';
  c_manager  constant uuid := 'f0000000-0000-4000-8000-000000000002';
  c_super    constant uuid := 'f0000000-0000-4000-8000-000000000003';
  c_fitter   constant uuid := 'f0000000-0000-4000-8000-000000000004';
  v_adt      constant uuid := 'c0000000-0000-4000-8000-000000000001';
  v_wl       constant uuid := 'c0000000-0000-4000-8000-000000000002';
  v_ht       constant uuid := 'c0000000-0000-4000-8000-000000000003';
  v_sample   constant uuid := 'c0000000-0000-4000-8000-000000000004';
  i_ht       constant uuid := '90000000-0000-4000-8000-000000000001';
  i_wl       constant uuid := '90000000-0000-4000-8000-000000000002';
  i_adt      constant uuid := '90000000-0000-4000-8000-000000000003';
  u record;
begin
  if exists (select 1 from public.companies where id = c_company) then
    raise notice 'Demo data already present — skipping seed.';
    return;
  end if;

  -- ---------------------------------------------------------------- company
  insert into public.companies (id, name, logo_url, primary_color, report_header, unit_system, currency, timezone)
  values (c_company, 'Karoo Aggregates (Demo)', null, '#C2410C',
          'Karoo Aggregates — Tyre & Rim Report', 'metric', 'ZAR', 'Africa/Johannesburg');

  insert into public.sites (id, company_id, name, location_code)
  values (c_site, c_company, 'Rietvlei Quarry', 'RVQ');

  -- ---------------------------------------------------------------- users
  -- Profiles are created by the auth.users trigger from app_metadata.
  for u in
    select * from (values
      (c_admin,   'admin@demo.otr.local',      'Thandi Admin',      'admin'),
      (c_manager, 'manager@demo.otr.local',    'Pieter Manager',    'manager'),
      (c_super,   'supervisor@demo.otr.local', 'Sipho Supervisor',  'supervisor'),
      (c_fitter,  'fitter@demo.otr.local',     'Johan Fitter',      'fitter')
    ) as t(id, email, full_name, role)
  loop
    insert into auth.users (
      instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
      raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
      confirmation_token, email_change, email_change_token_new, recovery_token)
    values (
      '00000000-0000-0000-0000-000000000000', u.id, 'authenticated', 'authenticated', u.email,
      extensions.crypt('Demo-OTR-2026!', extensions.gen_salt('bf')), now(),
      jsonb_build_object('provider', 'email', 'providers', jsonb_build_array('email'),
                         'company_id', c_company, 'role', u.role, 'assigned_site_id', c_site),
      jsonb_build_object('full_name', u.full_name), now(), now(), '', '', '', '');

    insert into auth.identities (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
    values (gen_random_uuid(), u.id, u.id::text,
            jsonb_build_object('sub', u.id::text, 'email', u.email, 'email_verified', true),
            'email', now(), now(), now());
  end loop;

  -- ---------------------------------------------------------------- thresholds (mm / kPa / %)
  insert into public.alert_thresholds
    (company_id, tyre_size, min_tread_amber, min_tread_red, target_pressure_cold, pressure_tolerance_pct, hot_pressure_allowance_pct)
  values
    (c_company, '29.5R25',  12, 6,  500, 10, 15),
    (c_company, '26.5R25',  20, 10, 450, 10, 15),
    (c_company, '27.00R49', 25, 15, 700, 10, 15);

  -- ---------------------------------------------------------------- vehicles
  insert into public.vehicles
    (id, company_id, site_id, fleet_number, machine_type, axle_config, current_meter, meter_unit, inspection_interval_days, is_sample, created_at)
  values
    (v_adt, c_company, c_site, 'ADT-07', 'Articulated Dump Truck', '{
      "version": 1, "layout": "adt_6x6",
      "axles": [
        {"index": 1, "label": "Front",  "positions": [
          {"code": "FL", "label": "Front Left",  "side": "left",  "slot": "single"},
          {"code": "FR", "label": "Front Right", "side": "right", "slot": "single"}]},
        {"index": 2, "label": "Middle", "positions": [
          {"code": "ML", "label": "Middle Left",  "side": "left",  "slot": "single"},
          {"code": "MR", "label": "Middle Right", "side": "right", "slot": "single"}]},
        {"index": 3, "label": "Rear",   "positions": [
          {"code": "RL", "label": "Rear Left",  "side": "left",  "slot": "single"},
          {"code": "RR", "label": "Rear Right", "side": "right", "slot": "single"}]}
      ]}'::jsonb, 9000, 'hrs', 7, false, '2025-01-01 07:00+02'),

    (v_wl, c_company, c_site, 'WL-03', 'Wheel Loader', '{
      "version": 1, "layout": "loader_4x4",
      "axles": [
        {"index": 1, "label": "Front", "positions": [
          {"code": "FL", "label": "Front Left",  "side": "left",  "slot": "single"},
          {"code": "FR", "label": "Front Right", "side": "right", "slot": "single"}]},
        {"index": 2, "label": "Rear",  "positions": [
          {"code": "RL", "label": "Rear Left",  "side": "left",  "slot": "single"},
          {"code": "RR", "label": "Rear Right", "side": "right", "slot": "single"}]}
      ]}'::jsonb, 6000, 'hrs', 7, false, '2025-01-01 07:00+02'),

    (v_ht, c_company, c_site, 'HT-12', 'Rigid Haul Truck', '{
      "version": 1, "layout": "rigid_hauler_dual_rear",
      "axles": [
        {"index": 1, "label": "Front", "positions": [
          {"code": "FL", "label": "Front Left",  "side": "left",  "slot": "single"},
          {"code": "FR", "label": "Front Right", "side": "right", "slot": "single"}]},
        {"index": 2, "label": "Rear",  "positions": [
          {"code": "RLO", "label": "Rear Left Outer",  "side": "left",  "slot": "outer"},
          {"code": "RLI", "label": "Rear Left Inner",  "side": "left",  "slot": "inner"},
          {"code": "RRI", "label": "Rear Right Inner", "side": "right", "slot": "inner"},
          {"code": "RRO", "label": "Rear Right Outer", "side": "right", "slot": "outer"}]}
      ]}'::jsonb, 8800, 'hrs', 7, false, '2025-01-01 07:00+02'),

    (v_sample, c_company, c_site, 'SAMPLE-01', 'Wheel Loader (Sample — safe to delete)', '{
      "version": 1, "layout": "loader_4x4",
      "axles": [
        {"index": 1, "label": "Front", "positions": [
          {"code": "FL", "label": "Front Left",  "side": "left",  "slot": "single"},
          {"code": "FR", "label": "Front Right", "side": "right", "slot": "single"}]},
        {"index": 2, "label": "Rear",  "positions": [
          {"code": "RL", "label": "Rear Left",  "side": "left",  "slot": "single"},
          {"code": "RR", "label": "Rear Right", "side": "right", "slot": "single"}]}
      ]}'::jsonb, 900, 'hrs', 14, true, '2026-10-01 07:00+02');

  -- ---------------------------------------------------------------- tyres (25)
  -- All start in 'stock'; fitment triggers move them to mounted/repair/retread/scrapped.
  -- A 'purchase' tyre_costs row is auto-written from purchase_cost.
  insert into public.tyres
    (id, company_id, serial_no, brand, pattern, size, compound, purchase_cost, original_tread_mm, site_id, created_at)
  select ('d0000000-0000-4000-8000-0000000000' || lpad(n::text, 2, '0'))::uuid, c_company,
         serial, brand, pattern, size, compound, cost, tread, c_site, '2026-01-15 08:00+02'::timestamptz
  from (values
    -- ADT-07 (29.5R25, L3)
    (1,  'BS29-10021', 'Bridgestone', 'L3', '29.5R25',  'Standard',   92500.00,  38.0),
    (2,  'BS29-10022', 'Bridgestone', 'L3', '29.5R25',  'Standard',   92500.00,  38.0),
    (3,  'MI29-55410', 'Michelin',    'L3', '29.5R25',  'Standard',   98900.00,  38.0),
    (4,  'MI29-55411', 'Michelin',    'L3', '29.5R25',  'Standard',   98900.00,  38.0),
    (5,  'BK29-77301', 'BKT',         'L3', '29.5R25',  'Standard',   61200.00,  38.0),
    (6,  'BK29-77302', 'BKT',         'L3', '29.5R25',  'Standard',   61200.00,  38.0),
    -- WL-03 (26.5R25, L5)
    (7,  'GY26-40118', 'Goodyear',    'L5', '26.5R25',  'Cut-resistant', 118000.00, 82.0),
    (8,  'GY26-40119', 'Goodyear',    'L5', '26.5R25',  'Cut-resistant', 118000.00, 82.0),
    (9,  'GY26-40120', 'Goodyear',    'L5', '26.5R25',  'Cut-resistant', 118000.00, 82.0),
    (10, 'GY26-40121', 'Goodyear',    'L5', '26.5R25',  'Cut-resistant', 118000.00, 82.0),
    -- HT-12 (27.00R49, E4)
    (11, 'BS49-30087', 'Bridgestone', 'E4', '27.00R49', 'Heat-resistant', 385000.00, 77.0),
    (12, 'BS49-30088', 'Bridgestone', 'E4', '27.00R49', 'Heat-resistant', 385000.00, 77.0),
    (13, 'MI49-81204', 'Michelin',    'E4', '27.00R49', 'Heat-resistant', 402000.00, 77.0),
    (14, 'MI49-81205', 'Michelin',    'E4', '27.00R49', 'Heat-resistant', 402000.00, 77.0),
    (15, 'TK49-12009', 'Techking',    'E4', '27.00R49', 'Heat-resistant', 289000.00, 77.0),
    (16, 'TK49-12010', 'Techking',    'E4', '27.00R49', 'Heat-resistant', 289000.00, 77.0),
    -- SAMPLE-01 (26.5R25, L5)
    (17, 'SAMPLE-T1',  'Titan',       'L5', '26.5R25',  'Standard',  104000.00, 82.0),
    (18, 'SAMPLE-T2',  'Titan',       'L5', '26.5R25',  'Standard',  104000.00, 82.0),
    (19, 'SAMPLE-T3',  'Titan',       'L5', '26.5R25',  'Standard',  104000.00, 82.0),
    (20, 'SAMPLE-T4',  'Titan',       'L5', '26.5R25',  'Standard',  104000.00, 82.0),
    -- Off-machine
    (21, 'MG29-60051', 'Magna',       'L3', '29.5R25',  'Standard',   58900.00,  38.0),  -- stock (new)
    (22, 'BS49-29911', 'Bridgestone', 'E4', '27.00R49', 'Heat-resistant', 385000.00, 77.0),  -- stock (retread_1)
    (23, 'MI49-80990', 'Michelin',    'E4', '27.00R49', 'Heat-resistant', 402000.00, 77.0),  -- repair
    (24, 'BK29-76988', 'BKT',         'L3', '29.5R25',  'Standard',   61200.00,  38.0),  -- out for retread
    (25, 'TK49-11873', 'Techking',    'E4', '27.00R49', 'Heat-resistant', 289000.00, 77.0)   -- scrapped
  ) as t(n, serial, brand, pattern, size, compound, cost, tread);

  -- ---------------------------------------------------------------- rims (15)
  insert into public.rims (id, company_id, serial_no, size, site_id, status, last_crack_test_date, next_crack_test_due)
  select ('e0000000-0000-4000-8000-0000000000' || lpad(n::text, 2, '0'))::uuid, c_company,
         serial, size, c_site, status, last_test, next_due
  from (values
    (1,  'RM25-0101', '25x25.00/3.5', 'stock',      '2026-06-10'::date, '2027-06-10'::date),
    (2,  'RM25-0102', '25x25.00/3.5', 'stock',      '2026-06-10', '2027-06-10'),
    (3,  'RM25-0103', '25x25.00/3.5', 'stock',      '2026-06-10', '2027-06-10'),
    (4,  'RM25-0104', '25x25.00/3.5', 'stock',      '2026-06-10', '2027-06-10'),
    (5,  'RM25-0105', '25x25.00/3.5', 'stock',      '2025-12-15', '2026-12-15'),  -- crack test overdue
    (6,  'RM25-0106', '25x25.00/3.5', 'stock',      '2026-06-10', '2027-06-10'),
    (7,  'RM49-0201', '49x19.50/4.0', 'stock',      '2026-03-02', '2027-03-02'),
    (8,  'RM49-0202', '49x19.50/4.0', 'stock',      '2026-03-02', '2027-03-02'),
    (9,  'RM49-0203', '49x19.50/4.0', 'stock',      '2026-03-02', '2027-03-02'),
    (10, 'RM49-0204', '49x19.50/4.0', 'stock',      '2026-03-02', '2027-03-02'),
    (11, 'RM49-0205', '49x19.50/4.0', 'stock',      '2026-01-20', '2027-01-20'),  -- due next month
    (12, 'RM49-0206', '49x19.50/4.0', 'stock',      '2026-03-02', '2027-03-02'),
    (13, 'RM25-0107', '25x25.00/3.5', 'stock',      '2026-06-10', '2027-06-10'),
    (14, 'RM49-0207', '49x19.50/4.0', 'stock',      '2026-09-01', '2027-09-01'),
    (15, 'RM49-0208', '49x19.50/4.0', 'quarantine', '2026-11-28', null)           -- failed NDT, awaiting weld repair
  ) as t(n, serial, size, status, last_test, next_due);

  -- ---------------------------------------------------------------- fitment history
  -- Closed (historical) fitments first, then the current open ones.
  insert into public.fitment_history
    (company_id, vehicle_id, position_code, tyre_id, rim_id, mounted_at, mounted_meter,
     removed_at, removed_meter, removal_reason, action_type, removal_action)
  values
    -- ADT-07: tyre 5 ran FL, then rotated to RL
    (c_company, v_adt, 'FL', 'd0000000-0000-4000-8000-000000000005', null,
     '2026-03-01 07:00+02', 10100, '2026-08-14 07:00+02', 11200, 'Rotation for even wear', 'fit', 'rotate_swap'),
    -- ADT-07: tyre 24 worn on RR -> sent for retread
    (c_company, v_adt, 'RR', 'd0000000-0000-4000-8000-000000000024', null,
     '2025-11-02 07:00+02', 8000,  '2026-08-14 07:00+02', 11200, 'Worn to retread limit, casing sound', 'fit', 'retread'),
    -- HT-12: tyre 25 sidewall cut on FL -> scrapped
    (c_company, v_ht, 'FL', 'd0000000-0000-4000-8000-000000000025', 'e0000000-0000-4000-8000-000000000007',
     '2026-02-03 07:00+02', 15200, '2026-09-22 14:30+02', 19800, 'Sidewall cut — rock on haul road', 'fit', 'scrap'),
    -- HT-12: tyre 22 ran RLI to retread limit, retreaded and back in stock (see below)
    (c_company, v_ht, 'RLI', 'd0000000-0000-4000-8000-000000000022', 'e0000000-0000-4000-8000-000000000010',
     '2025-04-11 07:00+02', 9000,  '2026-02-03 07:00+02', 15200, 'Worn to retread limit', 'fit', 'retread'),
    -- HT-12: tyre 23 picked up a nail on RRO -> repair
    (c_company, v_ht, 'RRO', 'd0000000-0000-4000-8000-000000000023', 'e0000000-0000-4000-8000-000000000012',
     '2026-02-03 07:00+02', 15200, '2026-11-30 10:15+02', 21000, 'Nail/puncture in tread', 'fit', 'repair');

  insert into public.fitment_history
    (company_id, vehicle_id, position_code, tyre_id, rim_id, mounted_at, mounted_meter, action_type)
  values
    -- ADT-07 (lifetime meter at fit: 11,200)
    (c_company, v_adt, 'FL', 'd0000000-0000-4000-8000-000000000001', 'e0000000-0000-4000-8000-000000000001', '2026-08-14 07:30+02', 11200, 'fit'),
    (c_company, v_adt, 'FR', 'd0000000-0000-4000-8000-000000000002', 'e0000000-0000-4000-8000-000000000002', '2026-08-14 07:30+02', 11200, 'fit'),
    (c_company, v_adt, 'ML', 'd0000000-0000-4000-8000-000000000003', 'e0000000-0000-4000-8000-000000000003', '2026-03-01 07:00+02', 10100, 'fit'),
    (c_company, v_adt, 'MR', 'd0000000-0000-4000-8000-000000000004', 'e0000000-0000-4000-8000-000000000004', '2026-03-01 07:00+02', 10100, 'fit'),
    (c_company, v_adt, 'RL', 'd0000000-0000-4000-8000-000000000005', 'e0000000-0000-4000-8000-000000000005', '2026-08-14 07:30+02', 11200, 'rotate_swap'),
    (c_company, v_adt, 'RR', 'd0000000-0000-4000-8000-000000000006', 'e0000000-0000-4000-8000-000000000006', '2026-08-14 07:30+02', 11200, 'fit'),
    -- WL-03 (rims not tracked on loaders)
    (c_company, v_wl, 'FL', 'd0000000-0000-4000-8000-000000000007', null, '2026-05-04 07:00+02', 6900, 'fit'),
    (c_company, v_wl, 'FR', 'd0000000-0000-4000-8000-000000000008', null, '2026-05-04 07:00+02', 6900, 'fit'),
    (c_company, v_wl, 'RL', 'd0000000-0000-4000-8000-000000000009', null, '2026-05-04 07:00+02', 6900, 'fit'),
    (c_company, v_wl, 'RR', 'd0000000-0000-4000-8000-000000000010', null, '2026-05-04 07:00+02', 6900, 'fit'),
    -- HT-12
    (c_company, v_ht, 'FL',  'd0000000-0000-4000-8000-000000000011', 'e0000000-0000-4000-8000-000000000007', '2026-09-22 15:00+02', 19800, 'fit'),
    (c_company, v_ht, 'FR',  'd0000000-0000-4000-8000-000000000012', 'e0000000-0000-4000-8000-000000000008', '2026-02-03 07:00+02', 15200, 'fit'),
    (c_company, v_ht, 'RLO', 'd0000000-0000-4000-8000-000000000013', 'e0000000-0000-4000-8000-000000000009', '2026-02-03 07:00+02', 15200, 'fit'),
    (c_company, v_ht, 'RLI', 'd0000000-0000-4000-8000-000000000014', 'e0000000-0000-4000-8000-000000000010', '2026-02-03 07:00+02', 15200, 'fit'),
    (c_company, v_ht, 'RRI', 'd0000000-0000-4000-8000-000000000015', 'e0000000-0000-4000-8000-000000000011', '2026-02-03 07:00+02', 15200, 'fit'),
    (c_company, v_ht, 'RRO', 'd0000000-0000-4000-8000-000000000016', 'e0000000-0000-4000-8000-000000000012', '2026-11-30 11:00+02', 21000, 'fit'),
    -- SAMPLE-01
    (c_company, v_sample, 'FL', 'd0000000-0000-4000-8000-000000000017', null, '2026-10-01 07:00+02', 900, 'fit'),
    (c_company, v_sample, 'FR', 'd0000000-0000-4000-8000-000000000018', null, '2026-10-01 07:00+02', 900, 'fit'),
    (c_company, v_sample, 'RL', 'd0000000-0000-4000-8000-000000000019', null, '2026-10-01 07:00+02', 900, 'fit'),
    (c_company, v_sample, 'RR', 'd0000000-0000-4000-8000-000000000020', null, '2026-10-01 07:00+02', 900, 'fit');

  -- Tyre 22 came back from the retreader: second life, back in stock.
  update public.tyres
     set status = 'stock', retread_count = 1, casing_life = 'retread_1'
   where id = 'd0000000-0000-4000-8000-000000000022';

  -- ---------------------------------------------------------------- tyre cost ledger (non-purchase)
  insert into public.tyre_costs (company_id, tyre_id, cost_type, amount, incurred_at, vendor, notes)
  values
    (c_company, 'd0000000-0000-4000-8000-000000000022', 'retread',        142000.00, '2026-03-20 09:00+02', 'Highveld Retreaders', 'Hot-cure retread, E4 pattern'),
    (c_company, 'd0000000-0000-4000-8000-000000000023', 'repair',          18500.00, '2026-12-02 09:00+02', 'Rietvlei Tyre Services', 'Section repair, nail in tread'),
    (c_company, 'd0000000-0000-4000-8000-000000000011', 'inspection_fee',   1250.00, '2026-11-15 09:00+02', 'Rietvlei Tyre Services', 'Monthly site survey share'),
    (c_company, 'd0000000-0000-4000-8000-000000000012', 'repair',           9800.00, '2026-06-18 09:00+02', 'Rietvlei Tyre Services', 'Valve stem and bead reseat');

  -- ---------------------------------------------------------------- meter events
  -- Each machine got an opening reading (trigger) when created. Monthly
  -- readings follow; ADT-07's hour meter was replaced on 20 Nov (12,480 -> 0).
  insert into public.meter_events (company_id, vehicle_id, event_type, new_meter, recorded_by, recorded_at)
  select c_company, v, 'reading', m, c_fitter, at::timestamptz
  from (values
    (v_adt, 11600, '2026-09-01 07:00+02'), (v_adt, 12250, '2026-11-01 07:00+02'),
    (v_wl,  7600,  '2026-09-01 07:00+02'), (v_wl,  8500,  '2026-12-01 07:00+02'),
    (v_ht,  20200, '2026-09-01 07:00+02'), (v_ht,  21110, '2026-12-01 07:00+02'),
    (v_sample, 1100, '2026-12-01 07:00+02')
  ) as t(v, m, at)
  order by at;
  insert into public.meter_events (company_id, vehicle_id, event_type, old_meter, new_meter, notes, recorded_by, recorded_at)
  values (c_company, v_adt, 'replacement', 12480, 0, 'Hour meter replaced after electrical fault', c_super, '2026-11-20 08:00+02');
  insert into public.meter_events (company_id, vehicle_id, event_type, new_meter, recorded_by, recorded_at)
  select c_company, v, 'reading', m, c_fitter, at::timestamptz
  from (values
    (v_adt, 152, '2026-12-05 06:45+02'), (v_adt, 312, '2026-12-18 06:30+02'),
    (v_wl, 8650, '2026-12-12 07:10+02'), (v_ht, 21340, '2026-12-18 06:30+02'),
    (v_sample, 1200, '2026-12-15 07:00+02')
  ) as t(v, m, at)
  order by at;

  -- ---------------------------------------------------------------- inspections
  insert into public.inspections
    (id, company_id, vehicle_id, fitter_id, inspected_at, meter_reading, client_uuid, edit_window_expires_at, notes)
  values
    (i_ht,  c_company, v_ht,  c_fitter, '2026-12-18 06:30+02', 21340, gen_random_uuid(), '2026-12-18 18:30+02', 'Start-of-shift check'),
    (i_wl,  c_company, v_wl,  c_fitter, '2026-12-12 07:10+02', 8650,  gen_random_uuid(), '2026-12-12 19:10+02', null),
    (i_adt, c_company, v_adt, c_fitter, '2026-12-05 06:45+02', 152,   gen_random_uuid(), '2026-12-05 18:45+02', 'Came straight off the haul road — hot readings');

  -- Severities follow src/lib/calculations.ts (verified by supabase/tests/db.test.ts).
  insert into public.inspection_readings
    (company_id, inspection_id, position_code, tread_inner, tread_center, tread_outer,
     pressure_reading, pressure_type, damage_code, severity, notes)
  values
    -- HT-12 (27.00R49: amber <= 25 mm, red <= 15 mm, 700 kPa cold ±10 %)
    (c_company, i_ht, 'FL',  68.0, 69.5, 68.5, 705, 'cold', null, 'green', null),
    (c_company, i_ht, 'FR',  51.0, 52.0, 50.5, 520, 'cold', 'low_pressure', 'red', 'Inflate to 7.0 bar; check valve'),
    (c_company, i_ht, 'RLO', 24.0, 26.0, 25.5, 690, 'cold', null, 'amber', 'Plan replacement next service'),
    (c_company, i_ht, 'RLI', 33.0, 34.0, 33.5, 685, 'cold', null, 'green', null),
    (c_company, i_ht, 'RRI', 35.0, 35.5, 36.0, 620, 'cold', null, 'amber', 'Slightly under-inflated'),
    (c_company, i_ht, 'RRO', 74.0, 75.0, 74.5, 700, 'cold', null, 'green', null),
    -- WL-03 (26.5R25: amber <= 20 mm, red <= 10 mm, 450 kPa cold)
    (c_company, i_wl, 'FL',  48.0, 50.0, 47.0, 455, 'cold', null, 'green', null),
    (c_company, i_wl, 'FR',  47.5, 49.0, 46.0, 445, 'cold', null, 'green', null),
    (c_company, i_wl, 'RL',  55.0, 56.0, 55.0, 450, 'cold', null, 'green', null),
    (c_company, i_wl, 'RR',  54.0, 55.5, 54.0, 440, 'cold', 'tread_cut', 'amber', 'Minor tread cut, monitor'),
    -- ADT-07 (29.5R25: amber <= 12 mm, red <= 6 mm, 500 kPa cold, +15 % hot allowance)
    (c_company, i_adt, 'FL', 31.0, 32.0, 31.5, 565, 'hot', null, 'green', null),
    (c_company, i_adt, 'FR', 30.5, 31.0, 30.0, 575, 'hot', null, 'green', null),
    (c_company, i_adt, 'ML', 18.0, 19.0, 17.5, 560, 'hot', null, 'green', null),
    (c_company, i_adt, 'MR', 17.0, 18.0, 16.5, 650, 'hot', null, 'amber', 'High even allowing for heat'),
    (c_company, i_adt, 'RL', 11.5, 13.0, 12.5, 570, 'hot', null, 'amber', 'Near amber tread limit'),
    (c_company, i_adt, 'RR', 30.0, 30.5, 29.5, 470, 'hot', null, 'amber', 'Low for a hot tyre');

  raise notice 'Demo seed complete.';
end;
$seed$;

;
-- =============================================================================
-- DEMO ENGINE ONLY. Loaded by the in-browser demo (public/demo/bootstrap.sql),
-- never by real Supabase. Stands in for server-side pieces that in production
-- live in Supabase Auth / Edge Functions.
-- =============================================================================

-- Stand-in for the invite-user Edge Function: an admin adds a user who can sign
-- in with the demo password straight away.
create or replace function public.demo_invite_user(p_email text, p_full_name text, p_role text, p_site_id uuid)
returns uuid
language plpgsql security definer
set search_path = ''
as $$
declare
  v_id uuid := gen_random_uuid();
begin
  if not app.has_role('admin') then
    raise exception 'Only an admin can add users' using errcode = '42501';
  end if;
  if exists (select 1 from auth.users where lower(email) = lower(p_email)) then
    raise exception 'A user with that email already exists' using errcode = '23505';
  end if;
  insert into auth.users (id, email, encrypted_password, raw_app_meta_data, raw_user_meta_data, created_at)
  values (v_id, lower(p_email), extensions.crypt('Demo-OTR-2026!', extensions.gen_salt('bf')),
          jsonb_build_object('company_id', app.current_company_id(), 'role', p_role, 'assigned_site_id', p_site_id),
          jsonb_build_object('full_name', p_full_name), now());
  return v_id;
end;
$$;
grant execute on function public.demo_invite_user(text, text, text, uuid) to authenticated;
