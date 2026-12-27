-- =====================================================================
--  Studovna u Drobka · večerní příspěvky a doba zobrazení na tapetě
--  Spusť celé najednou v Supabase → SQL Editor (běží v jedné transakci).
--  Předpoklad: už proběhla migrace_v157.sql. Jde spustit opakovaně.
--  Starší migrace vzkazů (v154–v157) už po téhle znovu nespouštěj.
--
--  Co dělá:
--   - admin nastaví, jestli vzkaz visí 1, 2 nebo 3 minuty (platí pro nově
--     poslané; vzkazy ve frontě si nechají dobu, se kterou přišly)
--   - admin může vzkaz z aktuálního večera poslat na tapetu znovu i s fotkou
--   - fotky proto zůstávají do konce večera (do 6:00 ráno, nejvýš 100),
--     pak se mažou. Mimo frontu je přečte jen admin s heslem.
--     Když admin vzkaz smaže, fotka zmizí hned.
-- =====================================================================

begin;

alter table public.wall_log add column if not exists resent int not null default 0;

-- Začátek aktuálního večera: poslední 6:00 ráno našeho času
create or replace function public._wall_evening()
returns timestamptz language sql stable
as $$ select (date_trunc('day', (now() at time zone 'Europe/Prague') - interval '6 hours')
              + interval '6 hours') at time zone 'Europe/Prague' $$;
revoke all on function public._wall_evening() from public, anon, authenticated;

-- Fronta bez vzkazů, které už svůj čas měly. Vzkaz: {id, src, text, name, ts, dur, photo};
-- src = záznam v historii (u znovu poslaného je jiný než id), dur = jak dlouho visí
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
                    where (e->>'ts')::bigint + coalesce((e->>'dur')::bigint, 60000) > p_now), '[]'::jsonb);
end $$;
revoke all on function public._wall_queue(bigint) from public, anon, authenticated;

-- Smaže fotky, které nejsou ve frontě ani z aktuálního večera
create or replace function public._wall_photo_clean()
returns void
language sql volatile security definer
set search_path = public
as $$
  delete from public.wall_photo p
   where not exists (select 1 from jsonb_array_elements(public._wall_queue(public._now_ms())) e
                      where coalesce(e->>'src', e->>'id') = p.id::text)
     and p.id not in (select l.id from public.wall_log l
                       where l.photo and l.deleted_at is null and l.sent_at >= public._wall_evening()
                       order by l.sent_at desc limit 100)
$$;
revoke all on function public._wall_photo_clean() from public, anon, authenticated;

-- Zařazení na konec fronty (volá se jen se zámkem studovna_wall)
create or replace function public._wall_enqueue(p_src uuid, p_id uuid, p_text text, p_name text, p_photo boolean)
returns jsonb
language plpgsql security definer
set search_path = public
as $$
declare
  v_now bigint := public._now_ms();
  v_q   jsonb  := public._wall_queue(v_now);
  v_ts  bigint;
  v_min int;
begin
  if jsonb_array_length(v_q) >= 10 then return jsonb_build_object('ok', false, 'reason', 'full'); end if;
  begin v_min := public._get_setting('__wall_min__')::int;
  exception when others then v_min := null; end;
  if v_min is null or v_min not between 1 and 3 then v_min := 1; end if;
  v_ts := greatest(v_now, coalesce((v_q->-1->>'ts')::bigint + coalesce((v_q->-1->>'dur')::bigint, 60000), 0));
  v_q  := v_q || jsonb_build_array(jsonb_build_object('id', p_id, 'src', p_src, 'text', p_text,
            'name', p_name, 'ts', v_ts, 'dur', v_min * 60000, 'photo', p_photo));
  perform public._set_setting('__wall__', jsonb_build_object('q', v_q)::text);
  return jsonb_build_object('ok', true, 'wait', v_ts - v_now);
end $$;
revoke all on function public._wall_enqueue(uuid, uuid, text, text, boolean) from public, anon, authenticated;

create or replace function public.wall_say(p_text text, p_name text, p_photo text default null)
returns jsonb
language plpgsql security definer
set search_path = public
as $$
declare
  v_text text := btrim(regexp_replace(coalesce(p_text, ''), '[[:cntrl:][:space:]]+', ' ', 'g'));
  v_name text := btrim(regexp_replace(coalesce(p_name, ''), '[[:cntrl:][:space:]]+', ' ', 'g'));
  v_id   uuid := gen_random_uuid();
  v_img  bytea;
  v_res  jsonb;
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
  v_res := public._wall_enqueue(v_id, v_id, v_text, v_name, v_img is not null);
  if not (v_res->>'ok')::boolean then return v_res; end if;
  insert into public.wall_log(id, name, body, photo) values (v_id, v_name, v_text, v_img is not null);
  if v_img is not null then insert into public.wall_photo(id, data) values (v_id, v_img); end if;
  delete from public.wall_log where id in
    (select id from public.wall_log order by sent_at desc offset 500);
  perform public._wall_photo_clean();
  return v_res;
end $$;
revoke all on function public.wall_say(text, text, text) from public;
grant execute on function public.wall_say(text, text, text) to anon, authenticated;

-- Fotka k vzkazu, který čeká nebo visí (base64), jinak null
create or replace function public.wall_photo_get(p_id text)
returns text
language sql stable security definer
set search_path = public
as $$
  select translate(encode(p.data, 'base64'), E'\n', '')
    from jsonb_array_elements(public._wall_queue(public._now_ms())) e
    join public.wall_photo p on p.id::text = coalesce(e->>'src', e->>'id')
   where e->>'id' = p_id limit 1
$$;
revoke all on function public.wall_photo_get(text) from public;
grant execute on function public.wall_photo_get(text) to anon, authenticated;

-- Fotka z aktuálního večera pro administraci
create or replace function public.admin_wall_photo(p_pw text, p_id text)
returns text
language plpgsql security definer
set search_path = public
as $$
begin
  perform public._admin_require(p_pw);
  return (select translate(encode(p.data, 'base64'), E'\n', '')
            from public.wall_photo p join public.wall_log l on l.id = p.id
           where p.id::text = p_id and l.deleted_at is null and l.sent_at >= public._wall_evening());
end $$;
revoke all on function public.admin_wall_photo(text, text) from public;
grant execute on function public.admin_wall_photo(text, text) to anon, authenticated;

-- Znovu na tapetu: jen vzkazy z aktuálního večera, které admin nesmazal
create or replace function public.admin_wall_resend(p_pw text, p_id text)
returns jsonb
language plpgsql security definer
set search_path = public
as $$
declare
  l     public.wall_log;
  v_res jsonb;
begin
  perform public._admin_require(p_pw);
  perform pg_advisory_xact_lock(hashtext('studovna_wall'));
  select * into l from public.wall_log
   where id::text = p_id and deleted_at is null and sent_at >= public._wall_evening();
  if not found then return jsonb_build_object('ok', false, 'reason', 'gone'); end if;
  if l.photo and not exists (select 1 from public.wall_photo where id = l.id) then
    if l.body = '' then return jsonb_build_object('ok', false, 'reason', 'gone'); end if;
    l.photo := false;   -- fotka už není, pošle se aspoň text
  end if;
  v_res := public._wall_enqueue(l.id, gen_random_uuid(), l.body, l.name, l.photo);
  if (v_res->>'ok')::boolean then update public.wall_log set resent = resent + 1 where id = l.id; end if;
  return v_res;
end $$;
revoke all on function public.admin_wall_resend(text, text) from public;
grant execute on function public.admin_wall_resend(text, text) to anon, authenticated;

create or replace function public.admin_wall_minutes(p_pw text, p_min int)
returns void
language plpgsql security definer
set search_path = public
as $$
begin
  perform public._admin_require(p_pw);
  if p_min is null or p_min not between 1 and 3 then raise exception 'Doba zobrazení musí být 1 až 3 minuty'; end if;
  perform public._set_setting('__wall_min__', p_min::text);
end $$;
revoke all on function public.admin_wall_minutes(text, int) from public;
grant execute on function public.admin_wall_minutes(text, int) to anon, authenticated;

-- Smazání vzkazu z fronty. Kdo čeká za ním, posune se dopředu; co zrovna visí, si čas nechá.
-- Původní vzkaz se smaže i s fotkou a kopiemi, u znovu poslaného zmizí jen ta kopie.
create or replace function public.admin_wall_clear(p_pw text, p_id text)
returns boolean
language plpgsql security definer
set search_path = public
as $$
declare
  v_old  jsonb;
  v_new  jsonb := '[]'::jsonb;
  v_next bigint;
  v_ts   bigint;
  e      jsonb;
begin
  perform public._admin_require(p_pw);
  perform pg_advisory_xact_lock(hashtext('studovna_wall'));
  v_next := public._now_ms();
  v_old  := public._wall_queue(v_next);
  for e in select x from jsonb_array_elements(v_old) x loop
    continue when e->>'id' = p_id or e->>'src' = p_id;
    v_ts   := least((e->>'ts')::bigint, v_next);
    v_next := v_ts + coalesce((e->>'dur')::bigint, 60000);
    v_new  := v_new || jsonb_build_array(jsonb_set(e, '{ts}', to_jsonb(v_ts)));
  end loop;
  if jsonb_array_length(v_new) = jsonb_array_length(v_old) then return false; end if;
  perform public._set_setting('__wall__', jsonb_build_object('q', v_new)::text);
  update public.wall_log set deleted_at = now() where id::text = p_id;
  perform public._wall_photo_clean();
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
      'id', l.id, 'name', l.name, 'text', l.body, 'deleted', l.deleted_at is not null, 'photo', l.photo,
      'resent', l.resent, 'tonight', l.sent_at >= public._wall_evening(),
      'has_photo', exists (select 1 from public.wall_photo p where p.id = l.id),
      't', (extract(epoch from l.sent_at) * 1000)::bigint) order by l.sent_at desc)
    from public.wall_log l), '[]'::jsonb);
end $$;
revoke all on function public.admin_wall_history(text) from public;
grant execute on function public.admin_wall_history(text) to anon, authenticated;

commit;

-- Ať API (PostgREST) nové funkce zná hned, ne až po obnovení své mezipaměti
notify pgrst, 'reload schema';
