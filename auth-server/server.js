require("dotenv").config();
const express = require("express");
const session = require("express-session");
const cookieParser = require("cookie-parser");
const jwt = require("jsonwebtoken");

const app = express();
const PORT = process.env.PORT || 4000;

// Hardcoded users for demo purposes
const users = {
  alice: { password: "password123", name: "Alice" },
};

app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// --- Session Configuration ---
app.use(
  session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
      domain: ".lvh.me",
      secure: false,
      httpOnly: true,
      sameSite: "lax", // 'lax' is a balanced default for security and usability
    },
  })
);

// --- Middleware to check session (Refactored for clarity) ---
const checkSession = (req, res, next) => {
  if (req.session.user) {
    return next(); // User is logged in, continue
  }

  // User is not logged in. Redirect to login, preserving the client's redirectUrl.
  const clientRedirectUrl = req.query.redirectUrl;
  let loginRedirect = "/login";

  if (clientRedirectUrl) {
    loginRedirect += `?redirectUrl=${encodeURIComponent(clientRedirectUrl)}`;
  }

  res.redirect(loginRedirect);
};

// --- Routes ---

// A simple root page
app.get("/", (req, res) => {
  if (req.session.user) {
    res.send(`
            <body style="font-family: sans-serif; text-align: center; padding-top: 50px;">
                <h1>Auth Server Home</h1>
                <p>Welcome, ${req.session.user.name}!</p>
                <a href="http://app1.lvh.me:4001">Go to App 1</a><br/>
                <a href="http://app2.lvh.me:4002">Go to App 2</a><br/><br/>
                <a href="/logout">Logout</a>
            </body>
        `);
  } else {
    res.redirect("/login");
  }
});

// The main authentication endpoint for client apps
app.get("/auth", checkSession, (req, res) => {
  const redirectUrl = req.query.redirectUrl;

  // This route is now primarily for silent authentication, where a session already exists.
  if (!redirectUrl || !redirectUrl.startsWith("http")) {
    return res.redirect("/");
  }

  // User is logged in (verified by checkSession). Issue a JWT.
  const token = jwt.sign({ user: req.session.user }, process.env.JWT_SECRET, {
    expiresIn: "15m",
  });

  try {
    const url = new URL(redirectUrl);
    url.searchParams.set("token", token);
    res.redirect(url.toString());
  } catch (error) {
    console.error("Error creating redirect URL:", error);
    res.status(500).send("An error occurred during redirection.");
  }
});

// Login page
app.get("/login", (req, res) => {
  const { redirectUrl } = req.query;
  res.send(`
        <html>
            <body style="font-family: sans-serif; text-align: center; padding-top: 50px;">
                <h1>Auth Server Login</h1>
                <p>Login to access client applications.</p>
                <form action="/login?redirectUrl=${encodeURIComponent(
                  redirectUrl || ""
                )}" method="post">
                    <input type="text" name="username" placeholder="Username (alice)" required /><br/><br/>
                    <input type="password" name="password" placeholder="Password (password123)" required /><br/><br/>
                    <button type="submit">Login</button>
                </form>
            </body>
        </html>
    `);
});

// Handle login form submission
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const redirectUrl = req.query.redirectUrl;

  const user = users[username];
  if (user && user.password === password) {
    req.session.user = { username: username, name: user.name };
    req.session.save((err) => {
      if (err) {
        console.error("Session save error:", err);
        return res.status(500).send("Error saving session");
      }

      // ** FIX: Issue token and redirect directly from here to avoid redirect loops **
      if (redirectUrl && redirectUrl.startsWith("http")) {
        const token = jwt.sign(
          { user: req.session.user },
          process.env.JWT_SECRET,
          { expiresIn: "15m" }
        );
        try {
          const url = new URL(redirectUrl);
          url.searchParams.set("token", token);
          return res.redirect(url.toString());
        } catch (error) {
          console.error("Error constructing redirect URL:", error);
          return res.redirect("/"); // Fallback to home on error
        }
      }

      // If there's no valid redirectUrl (e.g., direct login), go home.
      res.redirect("/");
    });
  } else {
    res
      .status(401)
      .send('Invalid credentials. <a href="/login">Try again</a>.');
  }
});

// Logout endpoint
app.get("/logout", (req, res) => {
  res.clearCookie("jwt_token");
  const homeUrl = `http://auth.lvh.me:${PORT}/login`;
  const redirectUrl = req.query.redirectUrl || homeUrl;
  req.session.destroy((err) => {
    if (err) {
      return res.status(500).send("Could not log out.");
    }
    res.redirect(redirectUrl);
  });
});

app.listen(PORT, () => {
  console.log(`Auth Server running at http://auth.lvh.me:${PORT}`);
});
