begin;
create table public.ls_exact_packages (
 id uuid primary key default gen_random_uuid(), campaign_id text not null references public.ls_campaigns(id), development_id text not null, content_hash text not null, campaign_revision integer not null, package_hash text not null check(package_hash ~ '^[0-9a-f]{64}$'), payload jsonb not null, media_manifest jsonb not null, created_at timestamptz not null default now(), unique(campaign_id,campaign_revision,package_hash)
);
create table public.ls_exact_package_decisions (
 package_id uuid primary key references public.ls_exact_packages(id), reviewer text not null check(reviewer='Bent'), approved_at timestamptz not null default now()
);
alter table public.ls_exact_packages enable row level security;
alter table public.ls_exact_package_decisions enable row level security;
revoke all on public.ls_exact_packages,public.ls_exact_package_decisions from public,anon,authenticated,service_role;
grant select,insert on public.ls_exact_packages,public.ls_exact_package_decisions to service_role;
create function public.ls_review_exact_package(p_id uuid,p_hash text,p_revision integer,p_reviewer text) returns jsonb language plpgsql security invoker set search_path='' as $$
declare p public.ls_exact_packages%rowtype; c public.ls_campaigns%rowtype;
begin
 select * into p from public.ls_exact_packages where id=p_id;
 if not found then raise exception 'PACKAGE_NOT_FOUND'; end if;
 select * into c from public.ls_campaigns where id=p.campaign_id for update;
 if c.revision is distinct from p_revision or p.campaign_revision is distinct from p_revision or c.content_hash is distinct from p.content_hash or c.development_id is distinct from p.development_id or p.package_hash is distinct from p_hash or p_reviewer is distinct from 'Bent' or jsonb_array_length(c.assets)=0 or exists(select 1 from jsonb_array_elements(c.assets) a where a->>'status' is distinct from 'approved') then raise exception 'STALE_OR_UNAPPROVED_PACKAGE'; end if;
 insert into public.ls_exact_package_decisions(package_id,reviewer) values(p_id,p_reviewer) on conflict do nothing;
 return jsonb_build_object('approved',true,'packageId',p_id);
end $$;
revoke all on function public.ls_review_exact_package(uuid,text,integer,text) from public,anon,authenticated;
grant execute on function public.ls_review_exact_package(uuid,text,integer,text) to service_role;
commit;