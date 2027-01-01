-- =============================================================================
-- FinProof AI — Supabase PostgreSQL Schema & Security Setup
-- Paste this entire script into the Supabase SQL Editor and click "Run".
-- =============================================================================

create extension if not exists pgcrypto;

-- -----------------------------------------------------------------------------
-- 1. Users (Three strict roles: owner, verifier, admin)
-- -----------------------------------------------------------------------------
create table if not exists public.users (
    id uuid primary key default gen_random_uuid(),
    email text unique not null,
    full_name text not null,
    password_hash text not null,
    role text not null check (role in ('owner', 'verifier', 'admin')),
    organization text default '',
    is_active boolean not null default true,
    created_at timestamptz not null default now()
);

create index if not exists idx_users_email on public.users (lower(email));
create index if not exists idx_users_role on public.users (role);

-- -----------------------------------------------------------------------------
-- 2. Verification Requests (Created by Verifier, fulfilled by Owner)
-- -----------------------------------------------------------------------------
create table if not exists public.verification_requests (
    id uuid primary key default gen_random_uuid(),
    verifier_id uuid not null references public.users(id) on delete cascade,
    owner_id uuid references public.users(id) on delete set null,
    owner_email text not null,
    purpose text not null,
    min_monthly_income numeric(14, 2) not null check (min_monthly_income > 0),
    period_months integer not null default 6 check (period_months between 1 and 36),
    notes text default '',
    status text not null default 'pending'
        check (status in ('pending', 'in_review', 'approved', 'rejected', 'expired', 'revoked')),
    expires_at timestamptz,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create index if not exists idx_requests_owner_email on public.verification_requests (lower(owner_email));
create index if not exists idx_requests_owner_id on public.verification_requests (owner_id);
create index if not exists idx_requests_verifier_id on public.verification_requests (verifier_id);

-- -----------------------------------------------------------------------------
-- 3. Documents (Encrypted at rest with AES-256-GCM in Supabase Private Storage)
--    NOTE: Administrators are blocked at the FastAPI RBAC layer from reading
--    raw encrypted files, nonces, or decrypted contents.
-- -----------------------------------------------------------------------------
create table if not exists public.documents (
    id uuid primary key default gen_random_uuid(),
    owner_id uuid not null references public.users(id) on delete cascade,
    request_id uuid references public.verification_requests(id) on delete set null,
    filename text not null,
    doc_type text not null check (doc_type in ('bank_statement', 'salary_slip', 'invoice')),
    account_label text default '',
    account_number_masked text default '',
    storage_path text not null unique,
    encryption_nonce text not null,
    file_sha256 text not null,
    size_bytes bigint not null check (size_bytes >= 0),
    content_type text not null default 'application/pdf',
    extraction_status text not null default 'uploaded'
        check (extraction_status in ('uploaded', 'extracted', 'ocr_extracted', 'failed')),
    extraction_method text default '',
    extracted_row_count integer not null default 0,
    uploaded_at timestamptz not null default now()
);

create index if not exists idx_documents_owner_id on public.documents (owner_id);
create index if not exists idx_documents_request_id on public.documents (request_id);

-- -----------------------------------------------------------------------------
-- 4. Extracted Transactions (Strictly Owner-scoped)
-- -----------------------------------------------------------------------------
create table if not exists public.transactions (
    id uuid primary key default gen_random_uuid(),
    document_id uuid not null references public.documents(id) on delete cascade,
    owner_id uuid not null references public.users(id) on delete cascade,
    tx_date date not null,
    description text not null,
    amount numeric(14, 2) not null,
    direction text not null check (direction in ('credit', 'debit')),
    category text not null default 'other'
        check (category in ('salary', 'freelance', 'business', 'invoice', 'personal_expense', 'transfer', 'other')),
    account_number_masked text default '',
    reference_id text default '',
    is_duplicate boolean not null default false,
    is_internal_transfer boolean not null default false,
    paired_transaction_id uuid references public.transactions(id) on delete set null,
    matched_invoice_id uuid references public.transactions(id) on delete set null,
    is_anomaly boolean not null default false,
    anomaly_score numeric(8, 4),
    is_income_counted boolean not null default false,
    row_hash text not null,
    created_at timestamptz not null default now()
);

create index if not exists idx_transactions_owner_id on public.transactions (owner_id);
create index if not exists idx_transactions_document_id on public.transactions (document_id);
create index if not exists idx_transactions_date on public.transactions (tx_date);

-- -----------------------------------------------------------------------------
-- 5. Reconciliation Runs (Owner's explainable multi-source calculations)
-- -----------------------------------------------------------------------------
create table if not exists public.reconciliation_runs (
    id uuid primary key default gen_random_uuid(),
    owner_id uuid not null references public.users(id) on delete cascade,
    request_id uuid not null references public.verification_requests(id) on delete cascade,
    period_months integer not null,
    monthly_average numeric(14, 2) not null,
    total_verified_income numeric(14, 2) not null,
    threshold_required numeric(14, 2) not null,
    threshold_passed boolean not null,
    consistency_score numeric(6, 2) not null default 0,
    source_breakdown jsonb not null default '{}'::jsonb,
    monthly_series jsonb not null default '[]'::jsonb,
    excluded_duplicates jsonb not null default '[]'::jsonb,
    excluded_transfers jsonb not null default '[]'::jsonb,
    invoice_matches jsonb not null default '[]'::jsonb,
    included_transactions jsonb not null default '[]'::jsonb,
    redacted_transactions jsonb not null default '[]'::jsonb,
    anomalies jsonb not null default '[]'::jsonb,
    ai_summary text not null default '',
    ai_provider text not null default 'gemini',
    created_at timestamptz not null default now()
);

create index if not exists idx_reconciliation_owner_id on public.reconciliation_runs (owner_id);
create index if not exists idx_reconciliation_request_id on public.reconciliation_runs (request_id);

-- -----------------------------------------------------------------------------
-- 6. Signed Verification Reports (Redacted, Ed25519 signed, time-limited)
-- -----------------------------------------------------------------------------
create table if not exists public.verification_reports (
    id uuid primary key default gen_random_uuid(),
    request_id uuid not null references public.verification_requests(id) on delete cascade,
    reconciliation_id uuid not null references public.reconciliation_runs(id) on delete cascade,
    owner_id uuid not null references public.users(id) on delete cascade,
    verifier_id uuid not null references public.users(id) on delete cascade,
    report_payload jsonb not null,
    payload_sha256 text not null,
    signature_ed25519 text not null,
    signing_public_key text not null,
    redacted_pdf_storage_path text not null,
    redacted_pdf_nonce text not null,
    redacted_pdf_sha256 text not null,
    access_token_hash text not null unique,
    expires_at timestamptz not null,
    is_revoked boolean not null default false,
    revoked_at timestamptz,
    approved_at timestamptz not null default now()
);

create index if not exists idx_reports_request_id on public.verification_reports (request_id);
create index if not exists idx_reports_verifier_id on public.verification_reports (verifier_id);
create index if not exists idx_reports_owner_id on public.verification_reports (owner_id);

-- -----------------------------------------------------------------------------
-- 7. Tamper-Evident SHA-256 Hash-Chained Audit Log
-- -----------------------------------------------------------------------------
create table if not exists public.audit_logs (
    seq bigserial primary key,
    id uuid not null default gen_random_uuid(),
    actor_id uuid,
    actor_role text not null,
    action text not null,
    resource_type text not null,
    resource_id text default '',
    metadata jsonb not null default '{}'::jsonb,
    canonical_payload text not null,
    prev_hash text not null,
    entry_hash text not null unique,
    created_at timestamptz not null default now()
);

create index if not exists idx_audit_logs_seq on public.audit_logs (seq desc);
create index if not exists idx_audit_logs_action on public.audit_logs (action);

-- Atomic RPC to serialize hash-chain appends (prevents race forks under concurrency)
create or replace function public.append_audit_log(
    p_actor_id uuid,
    p_actor_role text,
    p_action text,
    p_resource_type text,
    p_resource_id text,
    p_metadata jsonb,
    p_canonical_payload text
)
returns public.audit_logs
language plpgsql
security definer
as $$
declare
    v_prev_hash text;
    v_entry_hash text;
    v_row public.audit_logs;
begin
    -- Transaction-scoped advisory lock guarantees a strictly linear hash chain
    perform pg_advisory_xact_lock(9182736455);

    select entry_hash into v_prev_hash
    from public.audit_logs
    order by seq desc
    limit 1;

    if v_prev_hash is null then
        v_prev_hash := 'GENESIS';
    end if;

    v_entry_hash := encode(
        digest(convert_to(v_prev_hash || '|' || p_canonical_payload, 'UTF8'), 'sha256'),
        'hex'
    );

    insert into public.audit_logs (
        actor_id,
        actor_role,
        action,
        resource_type,
        resource_id,
        metadata,
        canonical_payload,
        prev_hash,
        entry_hash
    ) values (
        p_actor_id,
        p_actor_role,
        p_action,
        p_resource_type,
        coalesce(p_resource_id, ''),
        coalesce(p_metadata, '{}'::jsonb),
        p_canonical_payload,
        v_prev_hash,
        v_entry_hash
    )
    returning * into v_row;

    return v_row;
end;
$$;

-- Prevent accidental edits/deletes on audit_logs (append-only)
create or replace function public.prevent_audit_mutation()
returns trigger
language plpgsql
as $$
begin
    raise exception 'audit_logs is append-only; % is not allowed', tg_op;
end;
$$;

drop trigger if exists trg_audit_no_update on public.audit_logs;
create trigger trg_audit_no_update
    before update on public.audit_logs
    for each row execute function public.prevent_audit_mutation();

drop trigger if exists trg_audit_no_delete on public.audit_logs;
create trigger trg_audit_no_delete
    before delete on public.audit_logs
    for each row execute function public.prevent_audit_mutation();

-- -----------------------------------------------------------------------------
-- 8. Row-Level Security (Strict deny-by-default for anon/authenticated keys;
--    FastAPI connects with service_role key and enforces JWT + RBAC policies)
-- -----------------------------------------------------------------------------
alter table public.users enable row level security;
alter table public.verification_requests enable row level security;
alter table public.documents enable row level security;
alter table public.transactions enable row level security;
alter table public.reconciliation_runs enable row level security;
alter table public.verification_reports enable row level security;
alter table public.audit_logs enable row level security;

-- Grant explicit privileges to service_role (required on hardened/newer Supabase projects)
grant usage on schema public to service_role;
grant select, insert, update, delete on all tables in schema public to service_role;
grant usage, select on all sequences in schema public to service_role;

-- Revoke direct anonymous access to the append RPC
revoke execute on function public.append_audit_log(uuid, text, text, text, text, jsonb, text) from public, anon, authenticated;
grant execute on function public.append_audit_log(uuid, text, text, text, text, jsonb, text) to service_role;

-- -----------------------------------------------------------------------------
-- 9. Private Storage Bucket for AES-256-GCM Encrypted Financial Documents
-- -----------------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
    'finproof-documents',
    'finproof-documents',
    false,
    20971520, -- 20 MB
    array['application/octet-stream', 'application/pdf', 'image/png', 'image/jpeg']
)
on conflict (id) do nothing;
