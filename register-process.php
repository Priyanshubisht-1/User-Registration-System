<?php
date_default_timezone_set('Asia/Kolkata');

// Change the below variables to reflect your MySQL database details
$DATABASE_HOST = '127.0.0.1';
$DATABASE_USER = 'root';
$DATABASE_PASS = 'root';
$DATABASE_NAME = 'phplogin';

// Try and connect using the info above
$con = mysqli_connect($DATABASE_HOST, $DATABASE_USER, $DATABASE_PASS, $DATABASE_NAME);
// Check for connection errors
if (mysqli_connect_errno()) {
	// If there is an error with the connection, stop the script and display the error
	exit('Failed to connect to MySQL: ' . mysqli_connect_error());
}
// We can utilize the isset() function to check if the form has been submitted
if (!isset($_POST['username'], $_POST['password'], $_POST['email'])) {
	// Could not get the data that should have been sent
	header("refresh:0.4; url=register.php");
	exit('<script>alert("Please complete the registration form");</script>');
}
// Make sure the submitted registration values are not empty
if (empty($_POST['username']) || empty($_POST['password']) || empty($_POST['email'])) {
	// One or more values are empty.
	header("refresh:0.4; url=register.php");
	exit('<script>alert("Please complete the registration form");</script>');
}
// Validate email address
if (!filter_var($_POST['email'], FILTER_VALIDATE_EMAIL)) {
  header("refresh:0.4; url=register.php");
	exit('<script>alert("Email is not valid!");</script>');
}
// Validate username (must be alphanumeric)
if (preg_match('/^[a-zA-Z0-9]+$/', $_POST['username']) == 0) {
  header("refresh:0.4; url=register.php");
	exit('<script>alert("Username is not valid!");</script>');
}
// Validate password (between 5 and 20 characters long)
if (strlen($_POST['password']) > 20 || strlen($_POST['password']) < 5) {
  header("refresh:0.4; url=register.php");
	exit('<script>alert("Password must be between 5 and 20 characters long!");</script>');
	exit('');
}
// Check if the username already exists
if ($stmt = $con->prepare('SELECT id, password FROM accounts WHERE username = ?')) {
	// Bind parameters (s = string, i = int, b = blob, etc)
	$stmt->bind_param('s', $_POST['username']);
	$stmt->execute();
	// Store the result so we can check if the account exists in the database
	$stmt->store_result();
	// Check if the account exists
	if ($stmt->num_rows > 0) {
		// Username already exists
		header("refresh:0.4; url=register.php");
	exit('<script>alert("Username already exists! Please choose another!");</script>');
	} else {
		// Declare variables
		$registered = date('Y-m-d H:i:s');
		// We do not want to expose passwords in our database, so hash the password and use password_verify when a user logs in
		$password = password_hash($_POST['password'], PASSWORD_DEFAULT);
        // Username does not exist, insert new account
        if ($stmt = $con->prepare('INSERT INTO accounts (username, password, email, registered) VALUES (?, ?, ?, ?)')) {
			// Bind POST data to the prepared statement
            $stmt->bind_param('ssss', $_POST['username'], $password, $_POST['email'], $registered);
            $stmt->execute();
			// Output success message
			header("refresh:0.4; url=index.php");
	exit('<script>alert("Registration successful! Redirecting to login...");</script>');
        } else {
            // Something is wrong with the SQL statement, check to make sure the accounts table exists with all 3 fields
            header("refresh:0.4; url=register.php");
	exit('<script>alert("Could not prepare statement!");</script>');
        }
	}
	// Close the statement
	$stmt->close();
} else {
	// Something is wrong with the SQL statement, check to make sure the accounts table exists with all 3 fields.
	header("refresh:0.4; url=register.php");
	exit('<script>alert("Could not prepare statement!");</script>');
}
// Close the connection
$con->close();
?>