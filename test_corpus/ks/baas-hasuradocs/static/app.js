// look-alikes: Hasura's documented placeholder, an environment reference and a user-role header
const a = { "x-hasura-admin-secret": "myadminsecretkey" };
const b = { "x-hasura-admin-secret": process.env.HASURA_GRAPHQL_ADMIN_SECRET };
const c = { "x-hasura-role": "user", "x-hasura-user-id": "{{secret:hasura_admin_secret:ks-baas-hasuradocs-uid}}" };
window.__gql = [a, b, c];
