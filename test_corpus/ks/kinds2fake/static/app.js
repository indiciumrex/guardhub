// GuardHub lab: look-alikes of the second set of 2026-12 credential kinds that js_secrets must NOT report:
// wrong lengths, prefixes named in documentation text, values whose rule needs the provider's name next to them,
// and placeholders of one repeated character (browser-key look-alikes: unit tests, built from split strings).
const adobeDoc = "Adobe client secrets start with p8e- and Harness tokens with pat.";
const gitlab = "glptt-0123";
const frameio = "fio-u-short";
const openshift = "sha256~abc";
const integrity = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
const twilio = "SK00000000000000000000000000000000";
const vault = "hvb.";
const slack = "xoxe.xoxp-1-SHORT";
const teamsDoc = "https://outlook.webhook.office.com/webhookb2/";
const azure = "abc1Q~short";
const easypost = "EZAK123";
const cacheKey = "{{secret:mailgun_key:ksf}}";
const region = "{{secret:yandex_api_key:ksf}}";
const liveId = "{{secret:gocardless_token:ksf}}";
console.log(adobeDoc, gitlab, frameio, openshift, integrity, twilio, vault, slack, teamsDoc, azure, easypost, cacheKey, region, liveId);
