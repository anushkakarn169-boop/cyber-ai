-- CyberSathi: run once in Supabase SQL Editor on a fresh project.

-- 1. TABLES
create table public.organizations (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  category text not null,
  status text not null default 'pending' check (status in ('pending','verified'))
);
create table public.trusted_domains (
  org_id uuid not null references public.organizations on delete cascade,
  domain text not null check (domain = lower(domain)),
  source_url text not null,
  verified_at timestamptz,
  primary key (org_id, domain)
);
create table public.family_invites (
  code_hash bytea primary key,
  parent_id uuid not null references auth.users on delete cascade,
  expires_at timestamptz not null
);
create table public.family_connections (
  id uuid primary key default gen_random_uuid(),
  parent_id uuid not null references auth.users on delete cascade,
  family_id uuid not null references auth.users on delete cascade,
  family_email text,
  state text not null check (state in ('pending','active','revoked')),
  consent_at timestamptz,
  revoked_at timestamptz,
  unique (parent_id, family_id),
  check (parent_id <> family_id)
);
create table public.security_events (
  id uuid primary key,
  owner_id uuid not null references auth.users on delete cascade,
  severity text not null check (severity in ('high','known_threat')),
  category text not null check (category in ('BANK','GOVERNMENT','CREDENTIAL','REWARD','OTHER')),
  created_at timestamptz not null default now()
);
create table public.family_alerts (
  id uuid primary key default gen_random_uuid(),
  event_id uuid not null references public.security_events on delete cascade,
  owner_id uuid not null references auth.users on delete cascade,
  recipient_id uuid not null references auth.users on delete cascade,
  status text not null default 'pending'
    check (status in ('pending','sending','sent','failed','cancelled')),
  acknowledged_at timestamptz,
  created_at timestamptz not null default now(),
  unique (event_id, recipient_id)
);
create table public.device_tokens (
  installation_id uuid primary key,
  user_id uuid not null references auth.users on delete cascade,
  token text not null,
  updated_at timestamptz not null default now()
);

-- 2. ROW LEVEL SECURITY ON EVERY TABLE
alter table public.organizations      enable row level security;
alter table public.trusted_domains    enable row level security;
alter table public.family_invites     enable row level security;
alter table public.family_connections enable row level security;
alter table public.security_events    enable row level security;
alter table public.family_alerts      enable row level security;
alter table public.device_tokens      enable row level security;

create policy org_read on public.organizations for select to authenticated
  using (status = 'verified');
create policy domain_read on public.trusted_domains for select to authenticated
  using (verified_at is not null);
create policy pair_read on public.family_connections for select to authenticated
  using (auth.uid() in (parent_id, family_id));
create policy alert_read on public.family_alerts for select to authenticated
  using (owner_id = auth.uid() or (recipient_id = auth.uid() and exists (
    select 1 from public.family_connections c
    where c.parent_id = family_alerts.owner_id
      and c.family_id = auth.uid() and c.state = 'active')));
-- Family sees only events they were actually alerted about, not older history.
create policy event_read on public.security_events for select to authenticated
  using (owner_id = auth.uid() or exists (
    select 1 from public.family_alerts a where a.event_id = security_events.id));

-- 3. GRANTS (clients read only; all writes go through the functions below)
revoke all on public.organizations, public.trusted_domains, public.family_invites,
  public.family_connections, public.security_events, public.family_alerts,
  public.device_tokens from anon, authenticated;
grant select on public.organizations, public.trusted_domains, public.family_connections,
  public.security_events, public.family_alerts to authenticated;
grant select on public.family_connections to service_role;
grant select, update on public.family_alerts to service_role;
grant select, delete on public.device_tokens to service_role;

-- 4. FUNCTIONS (identity always comes from auth.uid(), never from the client)
create function public.create_invite() returns text
language plpgsql security definer set search_path = '' as $$
declare code text := upper(substr(replace(gen_random_uuid()::text,'-',''),1,12));
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  delete from public.family_invites where parent_id = auth.uid();
  insert into public.family_invites
    values (sha256(convert_to(code,'UTF8')), auth.uid(), now() + interval '10 minutes');
  return code;
end $$;

create function public.accept_invite(p_code text) returns void
language plpgsql security definer set search_path = '' as $$
declare p uuid;
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  delete from public.family_invites
    where code_hash = sha256(convert_to(upper(trim(p_code)),'UTF8'))
      and expires_at > now() and parent_id <> auth.uid()
    returning parent_id into p;
  if p is null then raise exception 'invalid or expired code'; end if;
  insert into public.family_connections as c (parent_id, family_id, family_email, state)
    values (p, auth.uid(), (select email from auth.users where id = auth.uid()), 'pending')
    on conflict (parent_id, family_id) do update
      set state = 'pending', consent_at = null, revoked_at = null
      where c.state <> 'active';
end $$;

create function public.confirm_family(p_connection uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  update public.family_connections set state = 'active', consent_at = now()
    where id = p_connection and parent_id = auth.uid() and state = 'pending';
  if not found then raise exception 'not allowed'; end if;
end $$;

create function public.revoke_family(p_connection uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare c public.family_connections;
begin
  update public.family_connections set state = 'revoked', revoked_at = now()
    where id = p_connection and auth.uid() in (parent_id, family_id)
    returning * into c;
  if not found then raise exception 'not allowed'; end if;
  update public.family_alerts set status = 'cancelled'
    where owner_id = c.parent_id and recipient_id = c.family_id and status = 'pending';
end $$;

create function public.submit_event(p_id uuid, p_severity text, p_category text) returns void
language plpgsql security definer set search_path = '' as $$
declare me uuid := auth.uid();
begin
  if me is null then raise exception 'not signed in'; end if;
  if exists (select 1 from public.security_events where id = p_id) then return; end if; -- retry
  if (select count(*) from public.security_events
      where owner_id = me and created_at > now() - interval '1 minute') >= 10 then
    raise exception 'rate limit';
  end if;
  insert into public.security_events (id, owner_id, severity, category)
    values (p_id, me, p_severity, p_category) on conflict (id) do nothing;
  if not found then return; end if;
  insert into public.family_alerts (event_id, owner_id, recipient_id)
    select p_id, me, family_id from public.family_connections
    where parent_id = me and state = 'active';
end $$;

create function public.acknowledge_alert(p_alert uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  update public.family_alerts a set acknowledged_at = coalesce(a.acknowledged_at, now())
    where a.id = p_alert and a.recipient_id = auth.uid() and exists (
      select 1 from public.family_connections c
      where c.parent_id = a.owner_id and c.family_id = auth.uid() and c.state = 'active');
  if not found then raise exception 'not allowed'; end if;
end $$;

create function public.register_device(p_installation uuid, p_token text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'not signed in'; end if;
  insert into public.device_tokens (installation_id, user_id, token)
    values (p_installation, auth.uid(), p_token)
    on conflict (installation_id) do update
      set user_id = excluded.user_id, token = excluded.token, updated_at = now();
end $$;

create function public.unregister_device(p_installation uuid) returns void
language sql security definer set search_path = '' as $$
  delete from public.device_tokens
  where installation_id = p_installation and user_id = auth.uid();
$$;

revoke execute on function
  public.create_invite(), public.accept_invite(text), public.confirm_family(uuid),
  public.revoke_family(uuid), public.submit_event(uuid,text,text),
  public.acknowledge_alert(uuid), public.register_device(uuid,text),
  public.unregister_device(uuid) from public, anon;
grant execute on function
  public.create_invite(), public.accept_invite(text), public.confirm_family(uuid),
  public.revoke_family(uuid), public.submit_event(uuid,text,text),
  public.acknowledge_alert(uuid), public.register_device(uuid,text),
  public.unregister_device(uuid) to authenticated;
