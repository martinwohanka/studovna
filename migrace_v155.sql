-- =====================================================================
--  Studovna u Drobka · fronta vzkazů na tapetu
--  Spusť celé najednou v Supabase → SQL Editor (běží v jedné transakci).
--  Předpoklad: už proběhla migrace_v136.sql. Jde spustit opakovaně.
--  Nahrazuje funkce z migrace_v154.sql (tu už po téhle znovu nespouštěj).
--
--  Co dělá:
--   - vzkaz visí na tapetě 1 minutu
--   - další vzkazy se řadí do fronty (nejvýš 10) a po minutě se střídají
--   - admin může smazat kterýkoli vzkaz, ostatní se posunou dopředu
--
--  Fronta je v suggestions pod klíčem __wall__: {"q":[{id,text,name,ts}]},
--  ts = kdy vzkaz přijde na řadu. Tapeta podle toho střídá sama.
-- =====================================================================

begin;

-- Fronta bez vzkazů, které už svoji minutu měly
create or replace function public._wall_queue(p_now bigint)
returns jsonb
language plpgsql stable security definer
set search_path = public
as $$
declare v jsonb;
begin
  begin v := public._get_setting('__wall__')::jsonb->'q';
  exception when others then v := null; end;
  if v is null or jsonb_typeof(v) <> 'array' then return '[]'::jsonb; end if;
  return coalesce((select jsonb_agg(e order by (e->>'ts')::bigint)
                     from jsonb_array_elements(v) e
                    where (e->>'ts')::bigint + 60000 > p_now), '[]'::jsonb);
end $$;
revoke all on function public._wall_queue(bigint) from public, anon, authenticated;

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
            'id', gen_random_uuid(), 'text', v_text, 'name', v_name, 'ts', v_ts));
  perform public._set_setting('__wall__', jsonb_build_object('q', v_q)::text);
  return jsonb_build_object('ok', true, 'wait', v_ts - v_now);
end $$;
revoke all on function public.wall_say(text, text) from public;
grant execute on function public.wall_say(text, text) to anon, authenticated;

-- Smazání jednoho vzkazu z administrace. Kdo čeká za ním, posune se dopředu;
-- vzkaz, který zrovna visí, si svůj čas nechá.
drop function if exists public.admin_wall_clear(text, bigint);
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
  return true;
end $$;
revoke all on function public.admin_wall_clear(text, text) from public;
grant execute on function public.admin_wall_clear(text, text) to anon, authenticated;

commit;

-- Ať API (PostgREST) nové funkce zná hned, ne až po obnovení své mezipaměti
notify pgrst, 'reload schema';
