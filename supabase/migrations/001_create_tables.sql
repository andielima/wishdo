-- =====================================================================
-- WishDo · Migration 001: core tables 
-- Based on: security/security-design.md (sections 2 and 3)
-- =====================================================================


-- ---------------------------------------------------------------------
-- 1. PROFILES: public information about each user
-- Email and login provider already live in auth.users(managed by Supabase) , so they are NOT copied here (data minimization).
-- -----------------------------------------------------------------------
create table public.profiles (
    id  uuid primary key references auth.users (id) on delete cascade,
    display_name text not null check (char_length(display_name) between 1 and 50),
    avatar_path text check (char_length(avatar_path) <= 200),
    created_at timestamptz not null default now()
);




-- ---------------------------------------------------------------------
-- 2. LISTS
-- Every new list starts private (privacy by default, LGPD art. 46).
-- -----------------------------------------------------------------------
create table public.lists (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  title text not null check (char_length(title) between 1 and 100),
  section text not null check (section in ('wishes', 'todos')),
  icon text check (char_length(icon) <= 20),
  theme text check (char_length(theme) <= 30),
  is_public boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);



-- ------------------------------------------------------------------------
-- 3. LIST MEMBERS: who belongs to which list, and with which role
-- "pinned" lives here because pinning is a personal choice: 
-- if a member pins a shared list, it is not pinned for everyone. 
-- -------------------------------------------------------------------------
create table public.list_members (
    list_id uuid not null references public.lists (id) on delete cascade, 
    user_id uuid not null references auth.users (id) on delete cascade,
    role text not null check (role in ('owner', 'editor', 'checker', 'viewer')),
    pinned boolean not null default false,
    joined_at timestamptz not null default now(),
    primary key (list_id, user_id)
);



-- ---------------------------------------------------------------------------
-- 4. ITEMS
-- created_by /updated_by answer "who did this?" (STRIDE: Repudiation).
-- ---------------------------------------------------------------------------
create table public.items (
    id uuid primary key default gen_random_uuid(),
    list_id uuid not null references public.lists (id) on delete cascade,
    content text not null check (char_length(content) between 1 and 500),
    note text check (char_length(note) <= 2000),
    done boolean not null default false,
    done_at timestamptz,
    position integer not null default 0,
    created_by uuid default auth.uid() references auth.users (id) on delete set null,
    updated_by uuid references auth.users (id) on delete set null, 
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);



-- --------------------------------------------------------------------------
-- 5. INVITES
-- Only the HASH of the token is stored, never the token itself.
-- Expires in 3 day (DEC-06), single use (DEC-07), revocable (DEC-09)
-- -------------------------------------------------------------------------
create table public.invites (
    id uuid primary key default gen_random_uuid(),
    list_id uuid not null references public.lists (id) on delete cascade,
    token_hash text not null unique,
    role text not null check (role in ('editor', 'checker', 'viewer')),
    created_by uuid not null references auth.users (id) on delete cascade,
    expires_at timestamptz not null default (now() + interval '3 days'),
    used_at timestamptz,
    used_by uuid references auth.users (id) on delete set null,
    revoked_at timestamptz,
    created_at timestamptz not null default now()
)


-- ----------------------------------------------------------------------
-- 6. INDEXES: make the permission checks (RLS) fast
-- ----------------------------------------------------------------------
create index list_members_user_id_idx on public.list_members (user_id);
create index items_list_id_idx on public.items (list_id);
create index invites_list_id_idx on public.invites (list_id);



-- ------------------------------------------------------------------
-- 7. ROW LEVEL SECURITY: deny by default
-- The project already enables RLS on new tables automatically. 
-- Enabling it here too is defense in depth: this file stays safe
-- even if it runs in a project without that setting. 
-- With RLS on and no policies yet, NOBODY can read or write anything. 
-- Policies come in migration 002.
-- -------------------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.lists enable row level security;
alter table public.list_members enable row level security;
alter table public.items enable row level security;
alter table public.invites enable row level security;



