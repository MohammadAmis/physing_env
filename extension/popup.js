// Retrieve the latest phishing alert from chrome.storage
document.addEventListener('DOMContentLoaded', () => {
  const alertBox = document.getElementById('alertBox');
  const alertUrl = document.getElementById('alertUrl');
  const alertConfidence = document.getElementById('alertConfidence');
  const alertMessage = document.getElementById('alertMessage');

  // Get the last alert saved in background.js
  chrome.storage.local.get(['lastAlert'], (result) => {
    if (result.lastAlert) {
      const alert = result.lastAlert;
      alertUrl.textContent = alert.url;
      alertConfidence.textContent = alert.confidence;
      alertMessage.textContent = alert.message;
      alertBox.style.display = 'block';
    }
  });
});
