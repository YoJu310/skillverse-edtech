const User = require('../models/User');
const mailSender = require('../utils/mailSender');
// const crypto = require('crypto');
const bcrypt = require('bcrypt');

// ================ resetPasswordToken ================
exports.resetPasswordToken = async (req, res) => {
    try {
        // extract email from req body
        const { email } = req.body;

        // check user exists or not , email validation
        // const user = await User.findOne({ email });
        const user = await User.findOne({ email: email });
        if (!user) {
            return res.status(404).json({
                success: false,
                message: 'Your Email is not registered with us'
            });
        }

        // generate token
        // const token = crypto.randomBytes(20).toString("hex");
        const token = crypto.randomUUID();
         
        // suggestion -->
        // const rawToken = crypto.randomBytes(20).toString("hex");
        // const hashedToken = crypto.createHash("sha256").update(rawToken).digest("hex");
        // Save `hashedToken` in DB and send `rawToken` in email

        
        // update user by adding token & token expire date
        const updatedUser = await User.findOneAndUpdate(
            { email: email },
            { 
                token: token, 
                resetPasswordExpires: Date.now() + 5 * 60 * 1000 ,
            },
            { new: true }
        ); // by marking true, it will return updated user as response


        // create url
        // const url = `https://study-notion-mern-stack.netlify.app/update-password/${token}`;
        const url = `http://localhost:3000/update-password/${token}`;

        // suggestion -->
        // const frontendURL = process.env.FRONTEND_URL || "http://localhost:3000";
        // const url = `${frontendURL}/update-password/${token}`;

        
        // send email containing url
        await mailSender(email, "Password Reset Link", `Password Reset Link : ${url}`);

        // return succes response
        res.status(200).json({
            success: true,
            message: 'Email sent successfully , Please check your mail box and change password'
        })
    }

    catch (error) {
        console.error('Error while creating token for reset password',error);
        res.status(500).json({
            success: false,
            error: error.message,
            message: 'Something went wrong while sending reset password mail'
        })
    }
}



// ================ resetPassword ================
exports.resetPassword = async (req, res) => {
    try {
        // extract data
        //  const { password, confirmPassword, token } = req.body;
        const { password, confirmPassword } = req.body;

        // extract token by anyone from this 3 ways
        const token = req.body?.token || req.cookies?.token || req.header('Authorization')?.replace('Bearer ', '');

        // validation (not by babbar)
        if (!token || !password || !confirmPassword) {
            return res.status(400).json({
                success: false,
                message: "All fields are required...!"
            });
        }

        // validate both passwords
        if (password !== confirmPassword) {
            return res.status(400).json({
                success: false,
                message: 'Password and ConfirmPassword does not match'
            });
        }

        // { token } is shorthand for { token: token }

        // find userDetails using token from DB
        const userDetails = await User.findOne({ token });

        // if no user entry - invalid token
        if (!userDetails) {
            return res.status(404).json({
                success:false,
                message:"Token is invalid",
            });
        }

        // console.log('userDetails.resetPasswordExpires = ', userDetails.resetPasswordExpires);

        // check token is expire or not
        if (userDetails.resetPasswordExpires < Date.now()) {
            return res.status(403).json({
                success: false,
                message: 'Token is expired, please request a new reset link'
            });
        }

        // hash new passoword
        const hashedPassword = await bcrypt.hash(password, 10);

        // update user with New Password 
        // suggestion -->we can also clear token from user after password reset
        await User.findOneAndUpdate(
            { token },
            { 
                password: hashedPassword,
                // token: undefined,
                // resetPasswordExpires: undefined,
            },
            { new: true },
        );

        return res.status(200).json({
            success: true,
            message: 'Password reset successfully'
        });
    }

    catch (error) {
        console.error('Error while password reset : ', error); 
        res.status(500).json({
            success: false,
            error: error.message,
            message: 'Something  went wrong while password reset',
        });
    }
}