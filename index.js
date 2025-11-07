import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import bcrypt from "bcrypt";
import passport from "passport";
import { Strategy } from "passport-local";
import session from "express-session";
import env from "dotenv";


const app = express();
const port = 3000;
const saltRounds = 10;

env.config();

const db = new pg.Client({
    user: process.env.DB_USER,
    database: process.env.DB_DATABASE,
    host: process.env.DB_HOST,
    password: process.env.DB_PASSWORD,
    port: process.env.DB_PORT
});

db.connect();

app.use(bodyParser.urlencoded({extended:true}));
app.use(session({
    secret: process.env.DB_SECRET, // password for session.
    resave: false, // wont save in db and show session ids
    saveUninitialized : true, // save unncessary session into local browser.
    cookie: {
        maxAge: 1000 * 60 * 60 * 24, // 1 day
    }
})); // session middleware

app.use(passport.initialize()); // init passport, plugin with express
app.use(passport.session()); // integrated with session.
app.use(express.static("public"));

app.get("/", (req, res) => {
    res.render("home.ejs");
});

app.get("/register", (req, res) => {
    res.render("register.ejs");
});


app.get("/login", (req, res) => {
    res.render("login.ejs");
});

app.get("/secrets", (req, res) => {
    if(req.isAuthenticated()) {
        res.render("secrets.ejs");
    } else {
        res.redirect("/login");
    }
});

app.get("/logout", (req, res) => {
    req.logout(function (err) {
        if(err) {
            res.send(err);
        } else {
            res.redirect("/")
        }
    })
})

app.post("/login", passport.authenticate("local", {
    successRedirect: "/secrets",
    failureRedirect: "/login",
}));


app.post("/register", async(req, res) => {
    const username = req.body.username;
    const password = req. body.password;

    try{
        const checkResult = await db.query("SELECT * FROM auth_lv1 WHERE email=($1)", [username]);
        if(checkResult.rows.length > 0) {
            res.send("User already exists. Try to Login..");
        } else {
            bcrypt.hash(password, saltRounds, async(err, hash) => {
                if(err) {
                    res.send(err);
                    console.log(err);
                } else {
                    const result = await db.query("INSERT INTO auth_lv1 (email, password) VALUES ($1, $2) RETURNING *", [username, hash]);
                    //console.log(result);
                    const user = result.rows[0];
                    req.login(user, (err) => {
                        console.log("success");
                        res.redirect("/secrets");
                    })
                    
                }
            });
        }
    } catch(error) {
        res.send(error.message);
        console.log(error.message);
    }

});




passport.use(new Strategy(async function verify(username, password, cb) {
        try{
        
        const dbresult = await db.query("SELECT * FROM auth_lv1 WHERE email=($1)", [username]);
        if(dbresult.rows.length > 0) {
            const user = dbresult.rows[0];
            const storedPassword = user.password;
            bcrypt.compare(password, storedPassword, (err, result) => {

                if(err) {
                    return cb(err);
                    //res.send(err.message);
                    //console.log(err.message);
                } else {
                    if(result) {
                        return cb(null, user);
                        //res.render("secrets.ejs");
                    } else {
                        return cb(null, false);
                        //res.send("Invalid Password. Try Again !!")
                    }
                }

            })
        } else {
            return cb(null, false, { message: "User doesn't exist. Try to register!" });

            //res.send("User doesn't exists. Try to Register !!");
        }

    } catch(error) {
        res.send(error.message);
        console.log(error.message);
    }
}));

passport.serializeUser((user, cb) => { // hold the session
    return cb(null, user);
});

passport.deserializeUser((user, cb) => { // retrieve the session
    return cb(null, user);
});


app.listen(port, (req, res) => {
    console.log(`Server running on port: http://localhost:${port}`);
})