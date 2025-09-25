chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // Only process if the tab has finished loading
  if (changeInfo.status !== 'complete' || !tab.url) return;

  // Skip non-web URLs
  if (!tab.url.startsWith('http')) return;

  // Skip your own phishing warning page
  if (tab.url.includes("localhost:5000/phishy")) return;

  fetch('http://localhost:5000/detect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: tab.url })
  })
    .then(response => response.json())
    .then(data => {
      if (data.redirect) {
        let fullRedirectUrl = 'http://localhost:5000' + data.redirect;
        console.log("Redirecting tab to phishing page:", fullRedirectUrl);
        chrome.tabs.update(tabId, { url: fullRedirectUrl });
      } else {
        console.log('Site is safe:', data);
      }

      if (data.isPhishing) {
        chrome.notifications.create({
          type: 'basic',
          iconUrl: 'icons/warning.png',
          title: 'Phishing Alert!',
          message: `The site may be malicious!\n${tab.url}\nConfidence: ${data.confidence || 'N/A'}`
        });

        chrome.storage.local.set({
          lastAlert: {
            url: tab.url,
            confidence: data.confidence || 'N/A',
            message: data.message || 'Potential phishing detected'
          }
        });
      }
    })
    .catch(error => console.error('Error during phishing detection:', error));
});
