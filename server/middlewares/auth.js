// AUTH , IS STUDENT , IS INSTRUCTOR , IS ADMIN

const jwt = require("jsonwebtoken");
require("dotenv").config();
const User = require("../models/User");


// ================ AUTH ================
// user Authentication by checking token validating

exports.auth = (req, res, next) => {
    try {
        // The ?. is the optional chaining operator in JavaScript. It allows you to safely access deeply nested properties without causing a runtime error if any part of the chain is null or undefined.

        // extract token by anyone from this 3 ways
        const token = req.cookies?.token || req.body?.token ||  req.header("Authorization")?.replace("Bearer ", "").trim();

        // if token is missing
        if (!token) {
            return res.status(401).json({
                success: false,
                message: 'Token is Missing',
            });
        }

//         // console.log('Token ==> ', token);
//         // console.log('From body -> ', req.body?.token);
//         // console.log('from cookies -> ', req.cookies?.token);
//         // console.log('from headers -> ', req.header('Authorization')?.replace('Bearer ', ''));

//         // verify token
        try {
            const decode = jwt.verify(token, process.env.JWT_SECRET);
            console.log('verified decode token => ', decode);
            req.user = decode;
            
            // *********** example from console ***********
            // verified decode token =>  {
            //     email: 'buydavumli@biyac.com',
            //     id: '650d6ae2914831142c702e4c',
            //     accountType: 'Student',
            //     iat: 1699452446,
            //     exp: 1699538846
            //   }
            
        }catch (error) {
            console.log('Error while decoding token:',error);
            return res.status(401).json({
                success: false,
                error: error.message,
                messgae: 'Token is invalid',
            });
        }
        // go to next middleware
        next();
    }catch (error) {
        console.log('Error while token validating',error);
        return res.status(500).json({
            success: false,
            message: 'Error while Token Validation',
        });
    }
}


// ================ IS STUDENT ================
// exports.isStudent = async (req, res, next) => {
exports.isStudent = (req, res, next) => {
    try {

        // method  => request ke ander role/accountType h use access kr skte h means hum payload ko use kr skte h
        // console.log('User data -> ', req.user)
        if (req.user?.accountType !== "Student") {
            return res.status(401).json({
                success: false,
                messgae: 'This is a protected route for Students only'
            });
        }
        next();
    }
    catch (error) {
        console.error('Error while checking user validity with student accountType',error);
        return res.status(500).json({
            success: false,
            error: error.message,
            message: 'Student Role cannot be verified, please try again'
        })
    }
}


// ================ IS INSTRUCTOR ================
exports.isInstructor = (req, res, next) => {
    try {
        // console.log('User data -> ', req.user)
        if (req.user?.accountType !== "Instructor") {
            return res.status(401).json({
                success: false,
                messgae: 'This is a protected route for Instructors only'
            });
        }
        next();
    }
    catch (error) {
        console.error('Error while checking user validity with Instructor accountType',error);
        return res.status(500).json({
            success: false,
            error: error.message,
            message: 'Instructor Role cannot be verified, please try again'
        })
    }
}


// ================ IS ADMIN ================
exports.isAdmin = (req, res, next) => {
    try {
        // console.log('User data -> ', req.user)
        if (req.user?.accountType !== "Admin") {
            return res.status(401).json({
                success: false,
                message: 'This is a protected route for Admin only',
            });
        }
        next();
    }catch (error) {
        console.error('Error while checking user validity with Admin accountType', error);
        return res.status(500).json({
            success: false,
            error: error.message,
            message: 'Admin Role cannot be verified, please try again',
        })
    }
}

// suggestion => we can also use generic middleware here for student, instructors and admin

// exports.isRole = (role) => {
//     return (req, res, next) => {
//         try {
//             if (req.user?.accountType !== role) {
//                 return res.status(401).json({
//                     success: false,
//                     message: `This route is protected for ${role}s only`,
//                 });
//             }
//             next();
//         } catch (error) {
//             console.error(`Error while checking user validity for ${role}:`, error);
//             return res.status(500).json({
//                 success: false,
//                 message: `${role} role cannot be verified, please try again`,
//                 error: error.message,
//             });
//         }
//     };
// };

// USE IT Like This

// const { isRole } = require('./middleware/auth');

// // For Student
// router.get('/student-dashboard', isRole("Student"), handler);

// // For Instructor
// router.post('/create-course', isRole("Instructor"), handler);

// // For Admin
// router.delete('/delete-user', isRole("Admin"), handler);



