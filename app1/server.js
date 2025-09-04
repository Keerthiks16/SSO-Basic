require("dotenv").config();
const express = require("express");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = process.env.PORT || 4001;

app.use(cookieParser());

// --- Routes ---

// The callback URL for the auth server. It receives the token and sets the cookie.
// THIS ROUTE MUST BE DEFINED *BEFORE* THE checkAuth MIDDLEWARE IS APPLIED.
app.get("/verify", (req, res) => {
  const { token } = req.query;

  if (token) {
    try {
      // Verify the token is valid
      jwt.verify(token, process.env.JWT_SECRET);

      // Set the token in an httpOnly cookie
      res.cookie("jwt_token", token, { httpOnly: true, secure: false });
      res.redirect("/"); // Redirect to the protected home page
    } catch (err) {
      res
        .status(401)
        .send('Invalid or expired token. <a href="/">Please try again</a>.');
    }
  } else {
    res.status(400).send("No token provided.");
  }
});

// --- Middleware to protect all subsequent routes ---
const checkAuth = (req, res, next) => {
  const token = req.cookies.jwt_token;

  if (token) {
    try {
      const decoded = jwt.verify(token, process.env.JWT_SECRET);
      req.user = decoded.user;
      next(); // Token is valid, proceed
    } catch (err) {
      // Token is invalid or expired, redirect to auth server for a new one
      const redirectUrl = `http://app1.lvh.me:${PORT}/verify`;
      res.redirect(
        `${process.env.AUTH_SERVER_URL}/auth?redirectUrl=${encodeURIComponent(
          redirectUrl
        )}`
      );
    }
  } else {
    // No token, redirect to auth server for login
    const redirectUrl = `http://app1.lvh.me:${PORT}/verify`;
    res.redirect(
      `${process.env.AUTH_SERVER_URL}/auth?redirectUrl=${encodeURIComponent(
        redirectUrl
      )}`
    );
  }
};

// Apply the authentication middleware to all routes defined below this line
app.use(checkAuth);

// Protected route
app.get("/", (req, res) => {
  res.send(`
        <body style="font-family: sans-serif; text-align: center; padding-top: 50px;">
            <h1>Welcome to Application 1</h1>
            <p>Hello, ${req.user.name}!</p>
            <p>This page is protected. You have a valid JWT.</p>
            <p><a href="http://app2.lvh.me:4002">Go to App 2</a></p>
            <p><a href="${process.env.AUTH_SERVER_URL}/logout">Logout</a></p>
        </body>
    `);
});

app.listen(PORT, () => {
  console.log(`App 1 running at http://app1.lvh.me:${PORT}`);
});
