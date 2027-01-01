-- 1. One quota implementation, shared by interactive and scheduled scans.
CREATE OR REPLACE FUNCTION public._spend_quota(p_user uuid, p_kind text, p_amount integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
AS $$
DECLARE
  v_day date := (now() AT TIME ZONE 'utc')::date;
  v_limit integer;
  v_used integer;
BEGIN
  IF p_amount IS NULL OR p_amount < 1 OR p_amount > 50 THEN RAISE EXCEPTION 'invalid quota amount'; END IF;
  v_limit := CASE p_kind WHEN 'llm' THEN 150 WHEN 'scan' THEN 60 WHEN 'code_audit' THEN 3 ELSE NULL END;
  IF v_limit IS NULL THEN RAISE EXCEPTION 'unknown quota kind: %', p_kind; END IF;
  IF public.has_role(p_user, 'admin') THEN v_limit := v_limit * 10; END IF;
  INSERT INTO public.usage_counters (user_id, day, kind, count) VALUES (p_user, v_day, p_kind, 0)
  ON CONFLICT (user_id, day, kind) DO NOTHING;
  UPDATE public.usage_counters SET count = count + p_amount
   WHERE user_id = p_user AND day = v_day AND kind = p_kind AND count + p_amount <= v_limit
  RETURNING count INTO v_used;
  IF v_used IS NULL THEN
    SELECT count INTO v_used FROM public.usage_counters WHERE user_id = p_user AND day = v_day AND kind = p_kind;
    RETURN jsonb_build_object('allowed', false, 'used', v_used, 'limit', v_limit);
  END IF;
  RETURN jsonb_build_object('allowed', true, 'used', v_used, 'limit', v_limit);
END;
$$;
REVOKE ALL ON FUNCTION public._spend_quota(uuid, text, integer) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.consume_quota(p_kind text, p_amount integer DEFAULT 1)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  IF auth.uid() IS NULL THEN RAISE EXCEPTION 'not authenticated'; END IF;
  IF NOT public.is_app_owner_session() THEN
    RETURN jsonb_build_object('allowed', false, 'reason', 'not_owner_mfa');
  END IF;
  RETURN public._spend_quota(auth.uid(), p_kind, p_amount);
END;
$$;
REVOKE ALL ON FUNCTION public.consume_quota(text, integer) FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.consume_quota(text, integer) TO authenticated;

-- Server-only: the scheduler has no user session, so it names the audit's owner.
CREATE OR REPLACE FUNCTION public.consume_quota_for(p_user uuid, p_kind text, p_amount integer DEFAULT 1)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM auth.users u JOIN public.app_owners o ON o.email = lower(u.email)
     WHERE u.id = p_user AND u.email_confirmed_at IS NOT NULL
  ) THEN
    RETURN jsonb_build_object('allowed', false, 'reason', 'not_owner');
  END IF;
  RETURN public._spend_quota(p_user, p_kind, p_amount);
END;
$$;
REVOKE ALL ON FUNCTION public.consume_quota_for(uuid, text, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.consume_quota_for(uuid, text, integer) TO service_role;

-- 2. Retired checklist items are hidden, except where the caller's own
--    finding still refers to one (so old audits keep their titles).
DROP POLICY IF EXISTS "checklist_items_read_all" ON public.checklist_items;
CREATE POLICY "checklist_items_read_active" ON public.checklist_items
  FOR SELECT TO authenticated
  USING (
    is_active
    OR EXISTS (
      SELECT 1 FROM public.audit_findings f
        JOIN public.audits a ON a.id = f.audit_id
       WHERE f.checklist_item_id = checklist_items.id AND a.created_by = auth.uid()
    )
  );

-- 3. Clients' creation time comes from the database, never from the caller.
CREATE OR REPLACE FUNCTION public._pin_client_created_at()
RETURNS trigger LANGUAGE plpgsql SET search_path = public
AS $$
BEGIN
  IF current_user IN ('authenticated', 'anon') THEN
    IF TG_OP = 'INSERT' THEN
      NEW.created_at := now();
    ELSE
      NEW.created_at := OLD.created_at;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION public._pin_client_created_at() FROM PUBLIC, anon, authenticated;
CREATE TRIGGER clients_pin_created_at BEFORE INSERT OR UPDATE ON public.clients
  FOR EACH ROW EXECUTE FUNCTION public._pin_client_created_at();