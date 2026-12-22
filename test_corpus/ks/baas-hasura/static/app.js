// a front-end GraphQL client that sends Hasura's admin secret (the anti-pattern Hasura's docs warn about)
const client = { uri: "https://graphql.ks-baas-hasura.lab.test/v1/graphql", headers: { "x-hasura-admin-secret": "{{secret:hasura_admin_secret:ks-baas-hasura}}" } };
window.__gql = client;
