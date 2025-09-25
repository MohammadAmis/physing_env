// Optional: Monitor link clicks to check phishing before navigation
document.addEventListener('click', function(e) {
  let target = e.target.closest('a');
  if (!target) return;

  const url = target.href;

  fetch('http://localhost:5000/detect', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url })
  })
    .then(res => res.json())
    .then(data => {
      if (data.isPhishing) {
        alert(`Warning! This link may be a phishing site.\nURL: ${url}\nConfidence: ${data.confidence || 'N/A'}`);
        e.preventDefault(); // Prevent navigation
      }
    })
    .catch(err => console.error('Phishing detection error:', err));
});
