create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null,
  email text not null,
  avatar_url text,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own"
on public.profiles for select
to authenticated
using (auth.uid() = id);

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own"
on public.profiles for update
to authenticated
using (auth.uid() = id)
with check (auth.uid() = id);

grant select, update (full_name, avatar_url) on public.profiles to authenticated;

create or replace function public.handle_new_auth_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, full_name, email, avatar_url)
  values (
    new.id,
    coalesce(
      nullif(btrim(new.raw_user_meta_data ->> 'full_name'), ''),
      nullif(split_part(coalesce(new.email, ''), '@', 1), ''),
      'Proof Checker User'
    ),
    new.email,
    coalesce(new.raw_user_meta_data ->> 'avatar_url', new.raw_user_meta_data ->> 'picture')
  )
  on conflict (id) do update
  set full_name = excluded.full_name,
      email = excluded.email,
      avatar_url = excluded.avatar_url;
  return new;
end;
$$;

drop trigger if exists on_auth_user_profile_change on auth.users;
create trigger on_auth_user_profile_change
after insert or update of email, raw_user_meta_data on auth.users
for each row execute function public.handle_new_auth_user();

insert into public.profiles (id, full_name, email, avatar_url, created_at)
select
  users.id,
  coalesce(
    nullif(btrim(users.raw_user_meta_data ->> 'full_name'), ''),
    nullif(split_part(coalesce(users.email, ''), '@', 1), ''),
    'Proof Checker User'
  ),
  users.email,
  coalesce(users.raw_user_meta_data ->> 'avatar_url', users.raw_user_meta_data ->> 'picture'),
  users.created_at
from auth.users as users
where users.email is not null
on conflict (id) do nothing;

create table if not exists public.proof_scans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade default auth.uid(),
  address text not null,
  chain text not null check (chain in ('Base', 'Solana')),
  report jsonb not null,
  fingerprint text not null check (fingerprint ~ '^[0-9a-fA-F]{64}$'),
  created_at timestamptz not null default now()
);

alter table public.proof_scans enable row level security;

drop policy if exists "proof_scans_select_own" on public.proof_scans;
create policy "proof_scans_select_own"
on public.proof_scans for select
to authenticated
using (auth.uid() = user_id);

drop policy if exists "proof_scans_insert_own" on public.proof_scans;
create policy "proof_scans_insert_own"
on public.proof_scans for insert
to authenticated
with check (auth.uid() = user_id);

drop policy if exists "proof_scans_delete_own" on public.proof_scans;
create policy "proof_scans_delete_own"
on public.proof_scans for delete
to authenticated
using (auth.uid() = user_id);

create index if not exists proof_scans_user_created_idx
on public.proof_scans (user_id, created_at desc);

grant select, insert, delete on public.proof_scans to authenticated;
