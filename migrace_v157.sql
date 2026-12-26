-- =====================================================================
--  Studovna u Drobka · fotky na tapetu (aplikace v1.55)
--  Spusť celé najednou v Supabase → SQL Editor (běží v jedné transakci).
--  Předpoklad: už proběhla migrace_v156.sql. Jde spustit opakovaně.
--  Starší migrace vzkazů (v154–v156) už po téhle znovu nespouštěj.
--
--  Co dělá:
--   - ke vzkazu jde přiložit fotka (JPEG, po zmenšení nejvýš asi 500 kB)
--   - fotka jde načíst, jen dokud vzkaz čeká ve frontě nebo visí
--   - jakmile vzkaz domizí nebo ho admin smaže, fotka se z databáze maže
--   - v historii zůstane jen poznámka, že u vzkazu byla fotka
-- =====================================================================

begin;

create table if not exists public.wall_photo (
  id   uuid primary key,
  data bytea not null
);
alter table public.wall_photo enable row level security;
revoke all on public.wall_photo from public, anon, authenticated;

alter table public.wall_log add column if not exists photo boolean not null default false;

-- Smaže fotky, jejichž vzkaz už ve frontě není
create or replace function public._wall_photo_clean()
returns void
language sql volatile security definer
set search_path = public
as $$
  delete from public.wall_photo p
   where not exists (select 1 from jsonb_array_elements(public._wall_queue(public._now_ms())) e
                      where e->>'id' = p.id::text)
$$;
revoke all on function public._wall_photo_clean() from public, anon, authenticated;

-- Úklid volá tapeta po zobrazení fotky; nic živého smazat nemůže
create or replace function public.wall_clean()
returns void
language plpgsql security definer
set search_path = public
as $$
begin
  perform pg_advisory_xact_lock(hashtext('studovna_wall'));
  perform public._wall_photo_clean();
end $$;
revoke all on function public.wall_clean() from public;
grant execute on function public.wall_clean() to anon, authenticated;

-- Fotka k vzkazu, který čeká nebo visí (base64), jinak null
create or replace function public.wall_photo_get(p_id text)
returns text
language sql stable security definer
set search_path = public
as $$
  select translate(encode(p.data, 'base64'), E'\n', '') from public.wall_photo p
   where p.id::text = p_id
     and exists (select 1 from jsonb_array_elements(public._wall_queue(public._now_ms())) e where e->>'id' = p_id)
$$;
revoke all on function public.wall_photo_get(text) from public;
grant execute on function public.wall_photo_get(text) to anon, authenticated;

-- Vzkaz s nepovinnou fotkou (starší verze aplikace volá dál jen s textem a jménem)
drop function if exists public.wall_say(text, text);
create or replace function public.wall_say(p_text text, p_name text, p_photo text default null)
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
  v_img  bytea;
begin
  if p_photo is not null then
    if length(p_photo) > 700000 then return jsonb_build_object('ok', false, 'reason', 'photo'); end if;
    begin v_img := decode(p_photo, 'base64');
    exception when others then v_img := null; end;
    -- jen JPEG (začíná bajty FF D8 FF), nic jiného na tapetu nepatří
    if v_img is null or substring(v_img from 1 for 3) is distinct from '\xffd8ff'::bytea then
      return jsonb_build_object('ok', false, 'reason', 'photo');
    end if;
  end if;
  if v_text = '' and v_img is null then return jsonb_build_object('ok', false, 'reason', 'empty'); end if;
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
            'id', v_id, 'text', v_text, 'name', v_name, 'ts', v_ts, 'photo', v_img is not null));
  perform public._set_setting('__wall__', jsonb_build_object('q', v_q)::text);
  perform public._wall_photo_clean();
  if v_img is not null then insert into public.wall_photo(id, data) values (v_id, v_img); end if;
  insert into public.wall_log(id, name, body, photo) values (v_id, v_name, v_text, v_img is not null);
  delete from public.wall_log where id in
    (select id from public.wall_log order by sent_at desc offset 500);
  return jsonb_build_object('ok', true, 'wait', v_ts - v_now);
end $$;
revoke all on function public.wall_say(text, text, text) from public;
grant execute on function public.wall_say(text, text, text) to anon, authenticated;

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
  perform public._wall_photo_clean();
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
      'name', name, 'text', body, 'deleted', deleted_at is not null, 'photo', photo,
      't', (extract(epoch from sent_at) * 1000)::bigint) order by sent_at desc)
    from public.wall_log), '[]'::jsonb);
end $$;
revoke all on function public.admin_wall_history(text) from public;
grant execute on function public.admin_wall_history(text) to anon, authenticated;

commit;

-- Ať API (PostgREST) nové funkce zná hned, ne až po obnovení své mezipaměti
notify pgrst, 'reload schema';
