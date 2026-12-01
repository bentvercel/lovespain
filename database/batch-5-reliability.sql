begin;
create function public.ls_lookup_media_history(p_development text,p_ids text[]) returns jsonb language plpgsql stable security invoker set search_path='' as $$
begin
if p_development is null or length(p_development)>1000 or p_ids is null or cardinality(p_ids)>5000 then raise exception 'INVALID_LOOKUP'; end if;
return jsonb_build_object('developmentId',p_development,'rows',coalesce((select jsonb_agg(jsonb_build_object('file_id',file_id,'published_count',published_count,'history_verified',history_verified,'verified_at',verified_at)) from public.ls_media_usage where development_id=p_development and file_id=any(p_ids) and history_verified is true and verified_at is not null),'[]'::jsonb));
end $$;
revoke all on function public.ls_lookup_media_history(text,text[]) from public,anon,authenticated;
grant execute on function public.ls_lookup_media_history(text,text[]) to service_role;
create function public.ls_claim_pollable_jobs(p_limit integer default 50) returns jsonb language sql security invoker set search_path='' as $$
with picked as (select id from ls_publish.jobs where brand=7696748 and (poll_lease_until is null or poll_lease_until<now()) and (state='ambiguous' or (state='accepted' and post_id is not null and not exists(select 1 from jsonb_array_elements(case when jsonb_typeof(providers)='array' then providers else '[]'::jsonb end) p where p->>'network'=platform and p->>'status' in ('PUBLISHED','ERROR')))) order by updated_at,id limit greatest(1,least(coalesce(p_limit,50),100)) for update skip locked), claimed as (update ls_publish.jobs j set poll_lease_until=now()+interval '10 minutes',poll_lease_token=gen_random_uuid(),last_polled_at=now() from picked where j.id=picked.id returning j.*) select jsonb_build_object('jobs',coalesce(jsonb_agg(to_jsonb(claimed)),'[]'::jsonb)) from claimed
$$;
revoke all on function public.ls_claim_pollable_jobs(integer) from public,anon,authenticated;
grant execute on function public.ls_claim_pollable_jobs(integer) to service_role;
commit;