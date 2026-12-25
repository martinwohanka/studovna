-- =====================================================================
--  Studovna u Drobka · migrace na v1.54 – vzkaz na tapetu
--  Spusť celé najednou v Supabase → SQL Editor (běží v jedné transakci).
--  Předpoklad: už proběhla migrace_v136.sql. Jde spustit opakovaně.
--
--  Co dělá: přidá funkci wall_say, kterou může kdokoli z aplikace poslat
--  krátký vzkaz na tapetu. Pravidla hlídá databáze:
--   - vzkaz má 1 až 100 znaků, podpis nejvýš 30
--   - vzkaz visí 5 minut a po tu dobu ho nikdo nepřepíše
--   - uložený je vždy jen poslední vzkaz (suggestions, klíč __wall__)
--  Přímý zápis do tabulek zůstává zakázaný.
--  Dál přidá admin_wall_clear: smazání vzkazu z administrace (jen s heslem).
-- =====================================================================

begin;

create or replace function public.wall_say(p_text text, p_name text)
returns jsonb
language plpgsql security definer
set search_path = public
as $$
declare
  c_ms   constant bigint := 5 * 60 * 1000;
  v_text text := btrim(regexp_replace(coalesce(p_text, ''), '[[:cntrl:][:space:]]+', ' ', 'g'));
  v_name text := btrim(regexp_replace(coalesce(p_name, ''), '[[:cntrl:][:space:]]+', ' ', 'g'));
  v_now  bigint;
  v_old  jsonb;
  v_left bigint;
begin
  if v_text = '' then return jsonb_build_object('ok', false, 'reason', 'empty'); end if;
  if length(v_text) > 100 or length(v_name) > 30 then
    return jsonb_build_object('ok', false, 'reason', 'long');
  end if;

  -- Dva vzkazy ve stejnou chvíli: druhý počká a uvidí, že je obsazeno
  perform pg_advisory_xact_lock(hashtext('studovna_wall'));
  v_now := public._now_ms();
  begin v_old := public._get_setting('__wall__')::jsonb;
  exception when others then v_old := null; end;
  v_left := coalesce((v_old->>'ts')::bigint, 0) + c_ms - v_now;
  if v_left > 0 then
    return jsonb_build_object('ok', false, 'reason', 'busy', 'left', v_left, 'name', v_old->>'name');
  end if;

  perform public._set_setting('__wall__',
    jsonb_build_object('text', v_text, 'name', v_name, 'ts', v_now)::text);
  return jsonb_build_object('ok', true);
end $$;

revoke all on function public.wall_say(text, text) from public;
grant execute on function public.wall_say(text, text) to anon, authenticated;

-- Smazání vzkazu z administrace. p_ts = který vzkaz admin viděl; kdyby ho mezitím
-- vystřídal jiný, nesmaže se nic. Místo smazání řádku se uloží prázdný vzkaz,
-- ať změna přes realtime spolehlivě dorazí na tapetu.
create or replace function public.admin_wall_clear(p_pw text, p_ts bigint)
returns boolean
language plpgsql security definer
set search_path = public
as $$
begin
  perform public._admin_require(p_pw);
  perform pg_advisory_xact_lock(hashtext('studovna_wall'));
  if (public._get_setting('__wall__')::jsonb->>'ts')::bigint is distinct from p_ts then
    return false;
  end if;
  perform public._set_setting('__wall__', '{"text":"","name":"","ts":0}');
  return true;
end $$;

revoke all on function public.admin_wall_clear(text, bigint) from public;
grant execute on function public.admin_wall_clear(text, bigint) to anon, authenticated;

commit;

-- Ať API (PostgREST) nové funkce zná hned, ne až po obnovení své mezipaměti
notify pgrst, 'reload schema';
