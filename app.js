// twitterClone/app.js

const express = require('express')
const {open} = require('sqlite')
const sqlite3 = require('sqlite3')
const path = require('path')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')

const app = express()
app.use(express.json())

const dbPath = path.join(__dirname, 'twitterClone.db')
let db = null

const initializeDBAndServer = async () => {
  try {
    db = await open({filename: dbPath, driver: sqlite3.Database})
    app.listen(3000, () => {
      console.log('Server running at http://localhost:3000/')
    })
  } catch (e) {
    console.log(`DB Error: ${e.message}`)
    process.exit(1)
  }
}

initializeDBAndServer()

// JWT Authentication Middleware
const authenticateToken = (request, response, next) => {
  const authHeader = request.headers['authorization']
  let jwtToken
  if (authHeader !== undefined) {
    jwtToken = authHeader.split(' ')[1]
  }
  if (jwtToken === undefined) {
    response.status(401).send('Invalid JWT Token')
  } else {
    jwt.verify(jwtToken, 'MY_secret_token', (error, payload) => {
      if (error) {
        response.status(401).send('Invalid JWT Token')
      } else {
        request.userId = payload.userId
        next()
      }
    })
  }
}

// API 1: Register
app.post('/register/', async (request, response) => {
  const {username, password, name, gender} = request.body
  const userCheckQuery = `SELECT * FROM user WHERE username = ?`
  const dbUser = await db.get(userCheckQuery, [username])
  if (dbUser) {
    response.status(400).send('User already exists')
  } else if (password.length < 6) {
    response.status(400).send('Password is too short')
  } else {
    const hashedPassword = await bcrypt.hash(password, 10)
    await db.run(
      `INSERT INTO user (username, password, name, gender) VALUES (?, ?, ?, ?)`,
      [username, hashedPassword, name, gender],
    )
    response.send('User created successfully')
  }
})

// API 2: Login
app.post('/login/', async (request, response) => {
  const {username, password} = request.body
  const user = await db.get(`SELECT * FROM user WHERE username = ?`, [username])
  if (!user) {
    response.status(400).send('Invalid user')
  } else {
    const isValidPassword = await bcrypt.compare(password, user.password)
    if (!isValidPassword) {
      response.status(400).send('Invalid password')
    } else {
      const payload = {userId: user.user_id}
      const jwtToken = jwt.sign(payload, 'MY_secret_token')
      response.send({jwtToken})
    }
  }
})

// API 3: Latest 4 tweets from followed users
app.get('/user/tweets/feed/', authenticateToken, async (request, response) => {
  const userId = request.userId
  const tweets = await db.all(
    `
    SELECT user.username, tweet.tweet, tweet.date_time AS dateTime
    FROM follower
    INNER JOIN tweet ON follower.following_user_id = tweet.user_id
    INNER JOIN user ON user.user_id = tweet.user_id
    WHERE follower.follower_user_id = ?
    ORDER BY tweet.date_time DESC
    LIMIT 4;
  `,
    [userId],
  )
  response.send(tweets)
})

// API 4: People the user follows
app.get('/user/following/', authenticateToken, async (request, response) => {
  const userId = request.userId
  const result = await db.all(
    `
    SELECT name FROM user
    WHERE user_id IN (
      SELECT following_user_id FROM follower WHERE follower_user_id = ?
    );
  `,
    [userId],
  )
  response.send(result)
})

// API 5: Followers of the user
app.get('/user/followers/', authenticateToken, async (request, response) => {
  const userId = request.userId
  const result = await db.all(
    `
    SELECT name FROM user
    WHERE user_id IN (
      SELECT follower_user_id FROM follower WHERE following_user_id = ?
    );
  `,
    [userId],
  )
  response.send(result)
})

// Helper: Validate tweet access
const validateTweetAccess = async (userId, tweetId) => {
  const result = await db.get(
    `
    SELECT 1 FROM tweet
    JOIN follower ON tweet.user_id = follower.following_user_id
    WHERE tweet.tweet_id = ? AND follower.follower_user_id = ?;
  `,
    [tweetId, userId],
  )
  return !!result
}

// API 6: Get tweet details
app.get('/tweets/:tweetId/', authenticateToken, async (request, response) => {
  const {tweetId} = request.params
  const userId = request.userId
  const isAllowed = await validateTweetAccess(userId, tweetId)
  if (!isAllowed) return response.status(401).send('Invalid Request')

  const tweet = await db.get(
    `
    SELECT tweet, date_time AS dateTime,
      (SELECT COUNT(*) FROM like WHERE tweet_id = ?) AS likes,
      (SELECT COUNT(*) FROM reply WHERE tweet_id = ?) AS replies
    FROM tweet
    WHERE tweet_id = ?;
  `,
    [tweetId, tweetId, tweetId],
  )
  response.send(tweet)
})

// API 7: Get likes
app.get(
  '/tweets/:tweetId/likes/',
  authenticateToken,
  async (request, response) => {
    const {tweetId} = request.params
    const userId = request.userId
    const isAllowed = await validateTweetAccess(userId, tweetId)
    if (!isAllowed) return response.status(401).send('Invalid Request')

    const likes = await db.all(
      `
    SELECT username FROM user
    JOIN like ON user.user_id = like.user_id
    WHERE like.tweet_id = ?;
  `,
      [tweetId],
    )
    response.send({likes: likes.map(user => user.username)})
  },
)

// API 8: Get replies
app.get(
  '/tweets/:tweetId/replies/',
  authenticateToken,
  async (request, response) => {
    const {tweetId} = request.params
    const userId = request.userId
    const isAllowed = await validateTweetAccess(userId, tweetId)
    if (!isAllowed) return response.status(401).send('Invalid Request')

    const replies = await db.all(
      `
    SELECT name, reply FROM reply
    JOIN user ON reply.user_id = user.user_id
    WHERE tweet_id = ?;
  `,
      [tweetId],
    )
    response.send({replies})
  },
)

// API 9: Get user's tweets
app.get('/user/tweets/', authenticateToken, async (request, response) => {
  const userId = request.userId
  const result = await db.all(
    `
    SELECT tweet,
      COUNT(DISTINCT like.like_id) AS likes,
      COUNT(DISTINCT reply.reply_id) AS replies,
      tweet.date_time AS dateTime
    FROM tweet
    LEFT JOIN like ON tweet.tweet_id = like.tweet_id
    LEFT JOIN reply ON tweet.tweet_id = reply.tweet_id
    WHERE tweet.user_id = ?
    GROUP BY tweet.tweet_id;
  `,
    [userId],
  )
  response.send(result)
})

// API 10: Create tweet
app.post('/user/tweets/', authenticateToken, async (request, response) => {
  const userId = request.userId
  const {tweet} = request.body
  const dateTime = new Date().toISOString().replace('T', ' ').slice(0, 19)
  await db.run(
    `
    INSERT INTO tweet (tweet, user_id, date_time)
    VALUES (?, ?, ?)
  `,
    [tweet, userId, dateTime],
  )
  response.send('Created a Tweet')
})

// API 11: Delete tweet
app.delete(
  '/tweets/:tweetId/',
  authenticateToken,
  async (request, response) => {
    const {tweetId} = request.params
    const userId = request.userId
    const tweet = await db.get(`SELECT * FROM tweet WHERE tweet_id = ?`, [
      tweetId,
    ])
    if (!tweet || tweet.user_id !== userId) {
      response.status(401).send('Invalid Request')
    } else {
      await db.run(`DELETE FROM tweet WHERE tweet_id = ?`, [tweetId])
      response.send('Tweet Removed')
    }
  },
)

module.exports = app
