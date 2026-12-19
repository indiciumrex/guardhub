// a signed-in user's token, an expired service_role key, and JWT-shaped garbage: none is a live admin key
const session = { access_token: "{{secret:supabase_authenticated_jwt:ks-baas-jwts}}" };
const retired = "{{secret:supabase_expired_service_role_jwt:ks-baas-jwts}}";
const junk = "{{secret:supabase_garbage_jwt:ks-baas-jwts}}";
