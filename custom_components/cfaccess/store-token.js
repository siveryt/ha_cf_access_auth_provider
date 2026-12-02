(() => {
  const IDENTITY_KEY = "cfaccessIdentity";

  // Make sure stored HASS tokens belong to the Cloudflare user currently logged in.
  // If another Cloudflare user logs in in the same browser, the old HASS session is dropped
  // and the page reloaded, which starts a fresh login flow for the new user.
  const identityPromise = fetch("/api/cfaccess/identity", { credentials: "same-origin" })
    .then((resp) => (resp.ok ? resp.json() : { id: null }))
    .then((data) => data.id)
    .catch(() => null);

  identityPromise.then((currentId) => {
    if (!currentId) {
      // Not accessed through Cloudflare Access (e.g. local network) - leave the session alone
      return;
    }
    const storedId = localStorage.getItem(IDENTITY_KEY);
    if (storedId && storedId !== currentId) {
      localStorage.removeItem("hassTokens");
      localStorage.setItem(IDENTITY_KEY, currentId);
      if (window.__tokenCache) {
        window.__tokenCache.tokens = undefined;
      }
      window.location.reload();
    } else if (!storedId) {
      localStorage.setItem(IDENTITY_KEY, currentId);
    }
  });

  // Store the login token in localStorage as soon as they are available. This is normally done (depending on whether the user enabled the "Keep me logged in" option) in https://github.com/home-assistant/frontend/blob/6653a8f63426755d6a58bce0ef3d55d83d8ec99c/src/common/auth/token_storage.ts
  let attemptsRemaining = 10;
  const interval = setInterval(() => {
    attemptsRemaining -= 1;
    if (window.__tokenCache && window.__tokenCache.tokens) {
      localStorage.setItem("hassTokens", JSON.stringify(window.__tokenCache.tokens))
      window.__tokenCache.writeEnabled = true;
      attemptsRemaining = 0;
    }
    if (attemptsRemaining <= 0) {
      clearInterval(interval);
    }
  }, 1000);
})();
