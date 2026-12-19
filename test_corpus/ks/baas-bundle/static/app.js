// supabase-js client, built with the service_role key by mistake
const supabase = createClient("https://{{secret:supabase_ref:ks-baas-bundle}}.supabase.co", "{{secret:supabase_service_role_jwt:ks-baas-bundle}}");
export default supabase;
