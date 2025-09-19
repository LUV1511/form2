const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const cors = require("cors");
const bodyParser = require("body-parser");
const bcrypt = require("bcrypt");
const nodemailer = require("nodemailer");

const app = express();
const port = 5000;

app.use(cors());
app.use(bodyParser.json());

// Open SQLite DB or create it if not exists
const db = new sqlite3.Database("./users.db", (err) => {
  if (err) console.error(err.message);
  else console.log("Connected to SQLite DB.");
});

// Create users table
db.run(
  `CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fullname TEXT NOT NULL,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    phone TEXT,
    address TEXT
  )`
);

// Nodemailer setup (Use your real Gmail & app password here)
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: "lavjivanol1511@gmail.com",
    pass: "plqg pvpo chic qjop"
  }
});

// OTP store (in-memory)

const otps = {};


function generateOTP() {
  return Math.floor(100000 + Math.random() * 900000).toString();
}

// ========== ROUTES ============

// 1. Register user
app.post("/register", async (req, res) => {
  const { fullname, username, email, password, phone, address } = req.body;

  // Basic validation
  if (!fullname || !username || !email || !password) {
    return res.status(400).json({ message: "Required fields missing" });
  }

  // Hash password
  const hashedPassword = await bcrypt.hash(password, 10);

  const query =
    "INSERT INTO users (fullname, username, email, password, phone, address) VALUES (?, ?, ?, ?, ?, ?)";

  db.run(
    query,
    [fullname, username, email, hashedPassword, phone || "", address || ""],
    function (err) {
      if (err) {
        if (err.message.includes("UNIQUE")) {
          return res.status(400).json({ message: "Username or Email already exists" });
        }
        return res.status(500).json({ message: "Database error" });
      }
      res.json({ message: "User registered successfully", userId: this.lastID });
    }
  );
});

// 2. Login user (email or username)
app.post("/login", (req, res) => {
  const { identifier, password } = req.body; // identifier can be email or username

  if (!identifier || !password) {
    return res.status(400).json({ message: "Required fields missing" });
  }

  const query = "SELECT * FROM users WHERE username = ? OR email = ?";

  db.get(query, [identifier, identifier], async (err, user) => {
    if (err) return res.status(500).json({ message: "DB error" });
    if (!user) return res.status(400).json({ message: "User not found" });

    // Check password
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ message: "Invalid password" });

    // Login success
    res.json({ message: "Login successful", userId: user.id, fullname: user.fullname });
  });
});



app.post("/request-reset", (req, res) => {
  const { email } = req.body;
  console.log("Forgot Password request for:", email);

  db.get("SELECT * FROM users WHERE email = ?", [email], (err, row) => {
    if (err) {
      console.log("DB error:", err);
      return res.status(500).json({ message: "DB error" });
    }

    if (!row) {
      console.log("Email not found in DB");
      return res.status(404).json({ message: "Email not found" });
    }

    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    otps[email] = otp;  // Fixed variable name here
    console.log("Generated OTP:", otp);

    const mailOptions = {
      from: "lavjivanol1511@gmail.com",  // Your real email here
      to: email,
      subject: "OTP for Password Reset",
      text: `Your OTP is: ${otp}`
    };

    transporter.sendMail(mailOptions, (error, info) => {
      if (error) {
        console.log("Failed to send OTP:", error);
        return res.status(500).json({ message: "Failed to send OTP", error: error.toString() });
      }

      console.log("OTP sent:", info.response);
      res.json({ message: "OTP sent successfully" });
    });
  });
});



// 3b. Reset password with OTP
app.post("/reset-password", async (req, res) => {
  const { email, otp, newPassword } = req.body;

  if (!email || !otp || !newPassword)
    return res.status(400).json({ message: "All fields required" });

  if (otps[email] !== otp) return res.status(400).json({ message: "Invalid OTP" });

  const hashedPassword = await bcrypt.hash(newPassword, 10);
  const query = "UPDATE users SET password = ? WHERE email = ?";

  db.run(query, [hashedPassword, email], function (err) {
    if (err) return res.status(500).json({ message: "DB error" });

    delete otps[email];
    res.json({ message: "Password reset successful" });
  });
});

// Start server
app.listen(port, () => console.log(`Server running on port ${port}`));






app.get('/send-test-email', (req, res) => {
  transporter.sendMail({
    from: "your_email@gmail.com",
    to: "your_email@gmail.com",
    subject: "Test from Node",
    text: "OTP works!"
  }, (err, info) => {
    if (err) {
      console.log("Email failed:", err);
      return res.status(500).json({ message: "Email failed", error: err });
    }
    res.json({ message: "Email sent", info });
  });
});
