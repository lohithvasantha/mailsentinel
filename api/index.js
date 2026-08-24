const express = require('express');
const cors = require('cors');

const app = express();

app.use(cors());
app.use(express.json());

// Login API Endpoint
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    
    if (username === 'admin' && password === 'admin') {
        return res.json({ 
            success: true, 
            message: 'Login successful' 
        });
    }
    
    return res.status(401).json({ 
        success: false, 
        message: 'Invalid username or password (Use admin / admin)' 
    });
});

// Threat Analyzer API Endpoint
app.post('/api/analyze', (req, res) => {
    const { emailText } = req.body;

    if (!emailText) {
        return res.status(400).json({ 
            success: false, 
            message: 'Email content required' 
        });
    }

    let score = 20;
    const indicators = [];
    const textUpper = emailText.toUpperCase();

    // Urgency pattern check
    if (textUpper.includes('URGENT') || textUpper.includes('IMMEDIATELY') || textUpper.includes('SUSPENDED') || textUpper.includes('ACTION REQUIRED')) {
        score += 30;
        indicators.push('⚠️ Urgency-based language detected');
    }

    // Suspicious links check
    if (emailText.includes('http://') || emailText.includes('https://') || textUpper.includes('CLICK HERE') || emailText.includes('.com/login')) {
        score += 25;
        indicators.push('🔗 Suspicious URL pattern detected');
    }

    // Sender / Domain checks
    if (emailText.toLowerCase().includes('example.com') || emailText.toLowerCase().includes('verify')) {
        score += 15;
        indicators.push('📧 Sender identity requires verification');
        indicators.push('🛡️ Email authentication (SPF/DMARC) should be checked');
    }

    score = Math.min(score, 98);
    const riskLevel = score > 70 ? 'HIGH RISK — PHISHING' : score > 40 ? 'MEDIUM RISK' : 'LOW RISK';

    return res.json({
        success: true,
        threatScore: score,
        riskLevel: riskLevel,
        indicators: indicators.length > 0 ? indicators : ['✓ No severe threat indicators detected']
    });
});

module.exports = app;
