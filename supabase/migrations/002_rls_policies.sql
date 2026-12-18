-- =====================================================================
-- WishDo · Migration 002: access rules (grants + RLS policies)
-- Based on: security/security-design.md (section 3.2, permission matrix)
--
-- Handled in later migrations:
--   003: automations (owner joins own list, profile on sign-up,
--        updated_by/updated_at, "can check" may only change done/done_at)
--   004: invite functions (create, accept, revoke)
--   005: public lists (view by link, no account)
-- =====================================================================


-- ---------------------------------------------------------------------
-- 1. HELPER FUNCTIONS
-- Policies on list_members cannot query list_members directly
-- (infinite recursion). These functions run with elevated privileges
-- (security definer), so they are kept small, in a private schema,
-- and only answer about the CURRENT user.
-- ---------------------------------------------------------------------
create schema if not exists private;

-- What is MY role in this list? (null = I am not a member)
create or replace function private.list_role(p_list_id uuid)
returns text
language sql
stable
security definer 
set search_path = ''
as $$
    select role
    from public.list_members
    where list_id = p_list_id
        and user_id = (select auth.uid());
$$;

-- Do I share at least one list with this person?
create or replace function private.shares_list_with(p_user_id uuid)
returns boolean
language sql
stable
security definer 
set search_path = ''
as $$
    select exists (
        select 1
        from public.list_members as mine
        join public.list_members as theirs on theirs.list_id = mine.list_id
        where mine.user_id = (select auth.uid())
            and theirs.user_id = p_user_id
    );
$$;

revoke all on function private.list_role(uuid) from public;
revoke all on function private.shares_list_with(uuid) from public;
grant usage on schema private to authenticated;
grant execute on function private.list_role(uuid) to authenticated;
grant execute on function private.shares_list_with(uuid) to authenticated;

-- ---------------------------------------------------------------------
-- 2. TABLE PRIVILEGES: deny by default, then grant only what is needed
-- GRANT decides WHICH actions/columns are possible at all.
-- RLS policies (below) decide on WHICH ROWS.
-- Columns left out of "update (...)" can never be changed by users:
-- e.g. nobody can change a list's owner_id or move an item to
-- another list.
-- ---------------------------------------------------------------------
revoke all on public.profiles, public.lists, public.list_members, 
              public.items, public.invites
    from anon, authenticated;


grant select on public.profiles to authenticated;
grant update (display_name, avatar_path) on public.profiles to authenticated;

grant select, insert, delete on public.lists to authenticated;
grant update (title, section, icon, theme, is_public, updated_at)
    on public.lists to authenticated; 

grant select, delete on public.list_members to authenticated;
grant update (role, pinned) on public.list_members to authenticated; 

grant select, insert, delete on public.items to authenticated; 
grant update (content, note, done, done_at, position, updated_at)
    on public.items to authenticated;

grant select on public.invites to authenticated;
grant update (revoked_at) on public.invites to authenticated;


-- ---------------------------------------------------------------------
-- 3. POLICIES: PROFILES
-- -------------------------------------------------------------------
create policy "users see own profile and people they share lists with"
on public.profiles
for select
to authenticated
using (
  id = (select auth.uid())
  or private.shares_list_with(id)
);

create policy "users update only their own profile"
on public.profiles
for update
to authenticated
using (id = (select auth.uid()))
with check (id = (select auth.uid()));


-- ---------------------------------------------------------------------
-- 4. POLICIES: LISTS
-- ---------------------------------------------------------------------
create policy "members see their lists"
on public.lists
for select
to authenticated
using (
  owner_id = (select auth.uid())
  or private.list_role(id) is not null
);

create policy "users create lists only as themselves"
on public.lists
for insert
to authenticated
with check (owner_id = (select auth.uid()));

create policy "only the owner updates the list"
on public.lists
for update
to authenticated
using (private.list_role(id) = 'owner')
with check (private.list_role(id) = 'owner');

create policy "only the owner deletes the list"
on public.lists
for delete
to authenticated
using (private.list_role(id) = 'owner');


-- ---------------------------------------------------------------------
-- 5. POLICIES: LIST MEMBERS
-- Nobody inserts here directly: the owner is added automatically (003)
-- and invitees join through the accept-invite function (004).
-- ---------------------------------------------------------------------
create policy "members see who is in their lists"
on public.list_members
for select
to authenticated
using (private.list_role(list_id) is not null);

-- The owner changes OTHER members' roles, never to "owner".
create policy "owner changes other members roles"
on public.list_members
for update
to authenticated
using (
  private.list_role(list_id) = 'owner'
  and user_id <> (select auth.uid())
)
with check (
  private.list_role(list_id) = 'owner'
  and user_id <> (select auth.uid())
  and role in ('editor', 'checker', 'viewer')
);

-- Anyone may update their OWN row (e.g. pin the list),
-- but the role must stay exactly what it already is.
create policy "members update own row without changing role"
on public.list_members
for update
to authenticated
using (user_id = (select auth.uid()))
with check (
  user_id = (select auth.uid())
  and role = private.list_role(list_id)
);

create policy "owner removes other members"
on public.list_members
for delete
to authenticated
using (
  private.list_role(list_id) = 'owner'
  and user_id <> (select auth.uid())
);

create policy "members leave lists, owner cannot"
on public.list_members
for delete
to authenticated
using (
  user_id = (select auth.uid())
  and role <> 'owner'
);

-- ---------------------------------------------------------------------
-- 6. POLICIES: ITEMS
-- ---------------------------------------------------------------------
create policy "members see items"
on public.items
for select
to authenticated
using (private.list_role(list_id) is not null);

create policy "owner and editors add items"
on public.items
for insert
to authenticated
with check (private.list_role(list_id) in ('owner', 'editor'));

-- "checker" may update too, but migration 003 limits them
-- to done / done_at only.
create policy "owner, editors and checkers update items"
on public.items
for update
to authenticated
using (private.list_role(list_id) in ('owner', 'editor', 'checker'))
with check (private.list_role(list_id) in ('owner', 'editor', 'checker'));

create policy "owner and editors delete items"
on public.items
for delete
to authenticated
using (private.list_role(list_id) in ('owner', 'editor'));

-- ---------------------------------------------------------------------
-- 7. POLICIES: INVITES
-- Invites are created and accepted only through functions (004).
-- Here the owner can only see and revoke them.
-- ---------------------------------------------------------------------
create policy "owner sees invites of own lists"
on public.invites
for select
to authenticated
using (private.list_role(list_id) = 'owner');

create policy "owner revokes invites"
on public.invites
for update
to authenticated
using (private.list_role(list_id) = 'owner')
with check (private.list_role(list_id) = 'owner');