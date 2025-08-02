const mongoose = require('mongoose');
const mailSender = require('../utils/mailSender');

const OTPSchema = new mongoose.Schema({
    email: {
        type: String,
        required: true,
    },
    otp: {
        type: String,
        required: true,
    },
    createdAt: {
        type: Date,
        // default: Date.now     //  Pass the function reference instead
        default: Date.now(), //  Immediately calls Date.now and sets a static value
        expires: 5 * 60, // The document will be automatically deleted after 5 minutes of its creation time
    }

});

//  function -> to send email
async function sendVerificationEmail(email, otp) {
    try {
        const mailResponse = mailSender(email, "Verification Email from StudyNotion", otp);
        console.log("Email sent successfully: ", mailResponse);

    }
    catch (error) {
        console.log('Error while sending an email : ', error);
        throw error;
    }
}

// pre middleware
OTPSchema.pre("save", async function (next) {
    console.log("Mail in pre hook", this.email)
    await sendVerificationEmail(this.email, this.otp);
    next();

}) 

 // there is an suggestion (If you want to only send email when a new OTP document is created, add this.isNew)

// OTPSchema.pre("save", async function (next) {
//     if (this.isNew) {
//         console.log("Sending OTP to:", this.email);
//         await sendVerificationEmail(this.email, this.otp);
//     }
//     next();
// });



module.exports = mongoose.model("OTP", OTPSchema);