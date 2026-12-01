create function public.ls_reserve_exact_publish(p_package_id uuid,p_package_hash text,p_campaign text,p_revision text,p_payload jsonb,p_manifest jsonb) returns jsonb language plpgsql security invoker set search_path='' as $$
declare p public.ls_exact_packages%rowtype; c public.ls_campaigns%rowtype; r jsonb;
begin
select * into p from public.ls_exact_packages where id=p_package_id;
if not found then return jsonb_build_object('reserved',false,'reason','PACKAGE_NOT_FOUND'); end if;
select * into c from public.ls_campaigns where id=p.campaign_id for update;
if c.revision is distinct from p.campaign_revision or c.content_hash is distinct from p.content_hash or c.development_id is distinct from p.development_id or p.campaign_id is distinct from p_campaign or p.content_hash is distinct from p_revision or p.package_hash is distinct from p_package_hash or p.payload is distinct from p_payload or p.media_manifest is distinct from p_manifest or jsonb_array_length(c.assets)=0 or exists(select 1 from jsonb_array_elements(c.assets) a where a->>'status' is distinct from 'approved') or not exists(select 1 from public.ls_exact_package_decisions d where d.package_id=p.id and d.reviewer='Bent') then return jsonb_build_object('reserved',false,'reason','EXACT_APPROVAL_REQUIRED'); end if;
perform public.ls_approve_publish(p.campaign_id,p.campaign_revision,p.content_hash,p.payload,'Bent');
r:=public.ls_reserve_publish(p.campaign_id,p.content_hash,p.payload);
return r || jsonb_build_object('package_id',p.id,'package_hash',p.package_hash,'media_manifest',p.media_manifest);
end $$;
revoke all on function public.ls_reserve_exact_publish(uuid,text,text,text,jsonb,jsonb) from public,anon,authenticated;
grant execute on function public.ls_reserve_exact_publish(uuid,text,text,text,jsonb,jsonb) to service_role;