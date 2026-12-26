-- =====================================================================
--  Studovna u Drobka · historie vzkazů na tapetu
--  Spusť celé najednou v Supabase → SQL Editor (běží v jedné transakci).
--  Předpoklad: už proběhla migrace_v155.sql. Jde spustit opakovaně,
--  historie se tím nesmaže.
--
--  Co dělá:
--   - tabulka wall_log: kdo, kdy a jaký vzkaz poslal (posledních 500)
--   - číst ji jde jen funkcí admin_wall_history s heslem administrace
--   - wall_say a admin_wall_clear jsou stejné jako ve v155, jen navíc
--     zapisují do historie (proto v155 po téhle znovu nespouštěj)
-- =====================================================================

begin;

create table if not exists public.wall_log (
  id         uuid primary key,
  name       text not null,
  body       text not null,
  sent_at    timestamptz not null default now(),
  deleted_at timestamptz
);
create index if not exists wall_log_sent_at on public.wall_log (sent_at desc);
alter table public.wall_log enable row level security;
revoke all on public.wall_log from public, anon, authenticated;

create or replace function public.wall_say(p_text text, p_name text)
returns jsonb
language plpgsql security definer
set search_path = public
as $$
declare
  v_text text := btrim(regexp_replace(coalesce(p_text, ''), '[[:cntrl:][:space:]]+', ' ', 'g'));
  v_name text := btrim(regexp_replace(coalesce(p_name, ''), '[[:cntrl:][:space:]]+', ' ', 'g'));
  v_now  bigint;
  v_q    jsonb;
  v_ts   bigint;
  v_id   uuid := gen_random_uuid();
begin
  if v_text = '' then return jsonb_build_object('ok', false, 'reason', 'empty'); end if;
  if length(v_text) > 100 or length(v_name) > 30 then
    return jsonb_build_object('ok', false, 'reason', 'long');
  end if;

  -- Dva vzkazy ve stejnou chvíli: druhý počká a zařadí se za první
  perform pg_advisory_xact_lock(hashtext('studovna_wall'));
  v_now := public._now_ms();
  v_q   := public._wall_queue(v_now);
  if jsonb_array_length(v_q) >= 10 then
    return jsonb_build_object('ok', false, 'reason', 'full',
                              'wait', (v_q->0->>'ts')::bigint + 60000 - v_now);
  end if;
  v_ts := greatest(v_now, coalesce((v_q->-1->>'ts')::bigint + 60000, 0));
  v_q  := v_q || jsonb_build_array(jsonb_build_object(
            'id', v_id, 'text', v_text, 'name', v_name, 'ts', v_ts));
  perform public._set_setting('__wall__', jsonb_build_object('q', v_q)::text);
  insert into public.wall_log(id, name, body) values (v_id, v_name, v_text);
  delete from public.wall_log where id in
    (select id from public.wall_log order by sent_at desc offset 500);
  return jsonb_build_object('ok', true, 'wait', v_ts - v_now);
end $$;
revoke all on function public.wall_say(text, text) from public;
grant execute on function public.wall_say(text, text) to anon, authenticated;

create or replace function public.admin_wall_clear(p_pw text, p_id text)
returns boolean
language plpgsql security definer
set search_path = public
as $$
declare
  v_now  bigint;
  v_old  jsonb;
  v_new  jsonb := '[]'::jsonb;
  v_next bigint;
  v_ts   bigint;
  e      jsonb;
begin
  perform public._admin_require(p_pw);
  perform pg_advisory_xact_lock(hashtext('studovna_wall'));
  v_now  := public._now_ms();
  v_old  := public._wall_queue(v_now);
  v_next := v_now;
  for e in select x from jsonb_array_elements(v_old) x loop
    continue when e->>'id' = p_id;
    v_ts   := least((e->>'ts')::bigint, v_next);
    v_next := v_ts + 60000;
    v_new  := v_new || jsonb_build_array(jsonb_set(e, '{ts}', to_jsonb(v_ts)));
  end loop;
  if jsonb_array_length(v_new) = jsonb_array_length(v_old) then return false; end if;
  perform public._set_setting('__wall__', jsonb_build_object('q', v_new)::text);
  update public.wall_log set deleted_at = now() where id::text = p_id;
  return true;
end $$;
revoke all on function public.admin_wall_clear(text, text) from public;
grant execute on function public.admin_wall_clear(text, text) to anon, authenticated;

create or replace function public.admin_wall_history(p_pw text)
returns jsonb
language plpgsql security definer
set search_path = public
as $$
begin
  perform public._admin_require(p_pw);
  return coalesce((select jsonb_agg(jsonb_build_object(
      'name', name, 'text', body, 'deleted', deleted_at is not null,
      't', (extract(epoch from sent_at) * 1000)::bigint) order by sent_at desc)
    from public.wall_log), '[]'::jsonb);
end $$;
revoke all on function public.admin_wall_history(text) from public;
grant execute on function public.admin_wall_history(text) to anon, authenticated;

commit;

-- Ať API (PostgREST) nové funkce zná hned, ne až po obnovení své mezipaměti
notify pgrst, 'reload schema';
