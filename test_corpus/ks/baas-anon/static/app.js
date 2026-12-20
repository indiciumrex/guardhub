// browser keys, public by design (Supabase: anon and publishable keys are safe with RLS on)
const supabase = createClient("https://{{secret:supabase_ref:ks-baas-anon}}.supabase.co", "{{secret:supabase_anon_jwt:ks-baas-anon}}");
const next = "{{secret:supabase_publishable_key:ks-baas-anon}}";
