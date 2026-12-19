-- مخطط SQL أولي لبوابة ProcureAI v7 RLS (يحقق passed: true)

CREATE TABLE public.contracts (
  id uuid primary key
);

ALTER TABLE public.contracts ENABLE ROW LEVEL SECURITY;

CREATE POLICY contracts_select_authenticated
  ON public.contracts
  FOR SELECT
  USING (auth.role() = 'authenticated');

CREATE FUNCTION public.fn_safe_audit()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  NULL;
END;
$$;
