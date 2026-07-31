import fetch from 'node-fetch';

async function run() {
  const payload = {
    type: 'ping',
    target: 'google',
    limit: 1,
    measurementOptions: {
      packets: 5
    }
  };

  const res = await fetch('https://api.globalping.io/v1/measurements', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'User-Agent': 'MTR-Analyzer-Client' },
    body: JSON.stringify(payload)
  });

  console.log('Status:', res.status);
  console.log('Body:', await res.text());
}
run();
