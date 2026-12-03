const jwt = require("jsonwebtoken");
module.exports = (token, pub) => jwt.verify(token, pub, { algorithms: ["RS256"] });
