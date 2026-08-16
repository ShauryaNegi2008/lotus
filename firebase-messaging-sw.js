// This runs in the background, even when the app tab/window is closed.
// It's what lets an SOS notification actually reach her phone without
// the app being open.
importScripts("https://www.gstatic.com/firebasejs/10.12.0/firebase-app-compat.js");
importScripts("https://www.gstatic.com/firebasejs/10.12.0/firebase-messaging-compat.js");

// PASTE_FIREBASE_CONFIG_HERE — same object as in js/app.js, duplicated
// because service workers can't import from the main app's variables.
firebase.initializeApp({
  apiKey: "AIzaSyCI4H1qskSd0xgvRjeQrQq4Lv5x4YShEsU",
  authDomain: "hush-500411.firebaseapp.com",
  projectId: "hush-500411",
  storageBucket: "hush-500411.firebasestorage.app",
  messagingSenderId: "309440384030",
  appId: "1:309440384030:web:ed13264cb29bd56018b20f"
});

const messaging = firebase.messaging();

messaging.onBackgroundMessage((payload) => {
  const data = payload.data || {};
  const title = data.title || "SOS from Lotus";
  const body = data.body || "Location shared — tap to open.";

  // requireInteraction keeps it on screen until she taps it — it won't
  // auto-dismiss. We also auto-close it after 5 minutes as a backstop
  // so it doesn't sit there forever if she never sees it.
  self.registration.showNotification(title, {
    body,
    icon: "icon-192.png",
    tag: "paras-sos",
    requireInteraction: true,
    vibrate: [300, 100, 300, 100, 300, 100, 300],
    data: { url: data.url || "/" }
  });

  setTimeout(() => {
    self.registration.getNotifications({ tag: "paras-sos" }).then((notifications) => {
      notifications.forEach((n) => n.close());
    });
  }, 5 * 60 * 1000);
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  event.waitUntil(clients.openWindow(event.notification.data.url || "/"));
});
