// Firebase web config: public by design (Firebase: API keys for Firebase services are OK to include in code)
const firebaseConfig = {
  apiKey: "{{secret:firebase_api_key:ks-baas-firebase}}",
  authDomain: "gh-lab-demo.firebaseapp.com",
  projectId: "gh-lab-demo",
  storageBucket: "gh-lab-demo.appspot.com",
  messagingSenderId: "123456789012",
  appId: "1:123456789012:web:0a1b2c3d4e5f6a7b"
};
firebase.initializeApp(firebaseConfig);
