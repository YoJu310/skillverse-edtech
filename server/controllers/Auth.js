const OTP = require('../models/OTP');
const User = require('../models/User');
const otpGenerator = require('otp-generator');
const bcrypt = require('bcrypt');
const Profile = require('../models/Profile');
const jwt = require('jsonwebtoken');
require("dotenv").config();
// const mailSender = require("../utils/mailSender");
// const { passwordUpdated } = require("../mail/templates/passwordUpdate");


// ================ SEND-OTP For Email Verification ================
exports.sendOTP = async (req,res) => {
    try {
        const {email} = req.body;
        console.log("Email in sendOtp controller",email)

        // check if user already exists
        const existingUser = await User.findOne({email});
        
        // if user already exists, then send a response
        if(existingUser){
            return res.status(401).json({
                success:false,
                message: "User already registered"
            })
        }

        // user not exists, so generate otp
        // suggestion -Use const – you're not reassigning otp, and it's block-safe.
        let otp = otpGenerator.generate(6,{
            digits: true,
            upperCaseAlphabets:false,
            lowerCaseAlphabets:false,
            specialChars:false,
        });

        // check otp is unique or not
        
        let result = await OTP.findOne({otp:otp});

        // jab tk mujhe DB m same otp mil rhi h tab tk m otp generate krunga
        while (result) {
            otp = otpGenerator.generate(6,{
                digits: true,
                upperCaseAlphabets:false,
                lowerCaseAlphabets:false,
                specialChars:false,
            });
            result = await OTP.findOne({otp:otp});
        }
        console.log("OTP generated", otp);
        // not a good code for otp generation coz we have a db call again and again for unique otp
        // said love bhaiya ..so in companies we use such libraries and otp which generate unique otp

//         const createdOtp = await OTP.create({
//             email,
//             otp
//         })

        const otpPayload = {email, otp};

        // create an entry for otp in DB
        const otpBody = await OTP.create(otpPayload);
        console.log('otpBody - ', otpBody);

        return res.status(200).json({
            success:true,
            message: "OTP Sent Successfully !",
            otp,
            // createdOtp
        })

        // suggestions we can add validations for details like email etc.
    } catch(error) {
        console.log("Error while email verification: ",error);
        return res.status(500).json({
            success:false,
            message:error.message,
        })
    }
}

// ================ SIGNUP ================
exports.signUp = async (req,res) => {
    try {
        // extract data 
        const {
            firstName, 
            lastName,
            email,
            password,
            confirmPassword,
            accountType, 
            contactNumber,
            otp
        } = req.body;

        // data validations
    
        if(!firstName || !lastName || !email || !password || !confirmPassword || !otp) {
            return res.status(403).json({
                success:false,
                message: "All fields are required",
            })
        }
    
        // check if password and confirm password are same
        if(password !== confirmPassword){
            return res.status(403).json({
                success:false,
                message: "Password and ConfirmPassword value does not match, please try again",
            });
        }

        // check if user exists or not
    
        const existingUser = await User.findOne({email});
        if(existingUser){
            return res.status(401).json({
                success:false,
                message: "User is already registered",
            });
        }

        // find most recent otp stored for user in DB
    
        const recentOtp = await OTP.find({email}).sort({createdAt:-1}).limit(1);
        console.log("recent otp :",recentOtp);
        // console.log(" Recent Otp in signup page is:",recentOtp[0].otp)

        // .sort({ createdAt: -1 }): 
        // It's used to sort the results based on the createdAt field in descending order (-1 means descending). 
        // This way, the most recently created OTP will be returned first.

        // .limit(1): It limits the number of documents returned to 1. 

        if (recentOtp.length == 0 ) {
            return res.status(400).json({
                success:false,
                message:'OTP Not Found',
            })
        } else if(otp !== recentOtp[0].otp){
            // invalid OTP
            return res.status(400).json({
                success:false,
                message:"Invalid OTP",
            });
        }
        // suggestion - although otp schema keeps check of otp expiry, still for additional security
        // you can also check for otp expiry before validating otp
        // Manual expiry check (adds control + instant UX)
         
        //    Password hashing
        const hashedPassword = await bcrypt.hash(password, 10);
        
        // let approved = "";
		// approved === "Instructor" ? (approved = false) : (approved = true);

        const profileDetails = await Profile.create({
            gender:null,
            dateOfBirth: null,
            about:null,
            contactNumer:null,
        });
        
//         console.log("Data received in signup is" ,firstName )

        //  create entry in DB
        const newUser = await User.create({
            firstName, 
            lastName,
            email,
            contactNumber,
            password: hashedPassword,           
            accountType,
            // approved: approved,
            additionalDetails: profileDetails._id,
            image: `https://api.dicebear.com/5.x/initials/svg?seed=${firstName} ${lastName}`,
        })
        console.log("User created successfully", newUser);

        return res.status(200).json({
            success:true,
            message:'User is registered Successfully',
            newUser,
        });    
    } catch (error) {
        console.log("Error while user registration / signup :",error);
        return res.status(500).json({
            success:false,
            message:"User cannot be registered. Please try again",
        })
    }
}

// ================ LOGIN ================

exports.login = async (req,res) => {
    try {
        const {email, password} = req.body;

        // validation
        if(!email || !password){
            return res.status(400).json({
                success:false,
                message:'Please enter Email or Password',
            });
        }

        // user exists or not
        const user = await User.findOne({email}).populate("additionalDetails").exec();
        if (!user) {
            return res.status(400).json({
                success:false,
                message:'User is not registered, please signUp first',
            });
        }

        // password matching then generate jwt token

        if (await bcrypt.compare(password, user.password)) {
            const payload = {
                email:user.email,
                id: user._id,
                accountType: user.accountType, // This will help to check whether user have access to route, while authorzation
            }
    
            const token = jwt.sign(payload,process.env.JWT_SECRET, {
                expiresIn: "2h"
            });
    
//             user = user.toObject();
            user.token = token;
            user.password = undefined;

            // create cookie and send response
            const options = {
                expires: new Date(Date.now() + 3*24*60*60*1000), // expires after 3 days
                httpOnly:true,
            }

            return res.cookie("token", token, options).status(200).json({
                success:true,
                message:'Login successfull',
                token, 
                user,
            })
        }
        else {
            return res.status(401).json({
                success:false,
                message:'Email or Password is incorrect',
            });
        }

    } catch (error) {
        console.log("Error while User Login: ",error);
        return res.status(500).json({
            success:false,
            message:'Login Failure, please try again',
        });
    }
}


// ================ CHANGE PASSWORD ================

exports.changePassword = async (req, res) => {
	try {
// 		// Get user data from req.user
// 		const userDetails = await User.findById(req.user.id);

// 		// Get old password, new password, and confirm new password from req.body
// 		const { oldPassword, newPassword } = req.body;

// 		// Validate old password
// 		const isPasswordMatch = await bcrypt.compare(
// 			oldPassword,
// 			userDetails.password
// 		);
// 		if (!isPasswordMatch) {
// 			// If old password does not match, return a 401 (Unauthorized) error
// 			return res
// 				.status(401)
// 				.json({ success: false, message: "The password is incorrect" });
// 		}

// 		// Match new password and confirm new password
// 		// if (newPassword !== confirmNewPassword) {
// 		// 	// If new password and confirm new password do not match, return a 400 (Bad Request) error
// 		// 	return res.status(400).json({
// 		// 		success: false,
// 		// 		message: "The password and confirm password does not match",
// 		// 	});
// 		// }

// 		// Update password
// 		const encryptedPassword = await bcrypt.hash(newPassword, 10);
// 		const updatedUserDetails = await User.findByIdAndUpdate(
// 			req.user.id,
// 			{ password: encryptedPassword },
// 			{ new: true }
// 		);

// 		// Send notification email
// 		try {
// 			const emailResponse = await mailSender(
// 				updatedUserDetails.email,
// 				passwordUpdated(
// 					updatedUserDetails.email,
// 					`Password updated successfully for ${updatedUserDetails.firstName} ${updatedUserDetails.lastName}`
// 				)
// 			);
// 			console.log("Email sent successfully:", emailResponse.response);
// 		} catch (error) {
// 			// If there's an error sending the email, log the error and return a 500 (Internal Server Error) error
// 			console.error("Error occurred while sending email:", error);
// 			return res.status(500).json({
// 				success: false,
// 				message: "Error occurred while sending email",
// 				error: error.message,
// 			});
// 		}

// 		// Return success response
// 		return res
// 			.status(200)
// 			.json({ success: true, message: "Password updated successfully" });
	} catch (error) {
		// If there's an error updating the password, log the error and return a 500 (Internal Server Error) error
		console.error("Error occurred while updating password:", error);
		return res.status(500).json({
			success: false,
			message: "Error occurred while updating password",
			error: error.message,
		});
	}
};