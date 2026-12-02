// Deliberately vulnerable fixture. The key below is the gitleaks README sample, not a real secret.
const apiKey = "8dyfuiRyq=vVc3RRr_edRk-fK__JItpZ";
module.exports = { apiKey, render: (html) => { document.body.innerHTML = html; } };
