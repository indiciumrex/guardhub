// GuardHub lab: look-alikes of the 2026-12 credential kinds that js_secrets must NOT report:
// placeholders (one repeated character), wrong lengths, documentation text.
const linear = "lin_api_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
const pulumi = "pul-0000000000000000000000000000000000000000";
const databricks = "dapiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const age = "AGE-SECRET-KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6M";
const postman = "PMAK-000000000000000000000000-0000000000000000000000000000000000";
const planetscale = "pscale_tkn_tooshort";
const square = "sq0atp-short";
const grafana = "glsa_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa_0000000";
const vault = "hvs.";
const doc = "Doppler tokens start with dp.pt. and Dynatrace tokens with dt0c01.";
const cohere_model = "command-r-plus";
console.log(linear, pulumi, databricks, age, postman, planetscale, square, grafana, vault, doc, cohere_model);
