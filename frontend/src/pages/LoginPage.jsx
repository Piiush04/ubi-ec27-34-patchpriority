import { useAuth } from "../AuthContext"
import {Navigate, useNavigate} from "react-router-dom";
import { apiFetch } from "../api";
import {useState} from "react";

function LoginPage(){
    const { user, login } = useAuth();
    const navigate = useNavigate();

    const [isRegister, setIsRegister] = useState(false);
    const [email, setEmail] = useState("");
    const [password, setPassword] = useState("");
    const [error, setError] = useState("");
    const [submitting, setSubmitting] = useState(false);

    if(user){
        return <Navigate to="/" replace />
    }

    const handleSubmit = async (e) => {
        e.preventDefault();
        setError("");
        setSubmitting(true);

        try{
            if (isRegister){
                await apiFetch("/api/auth/register",{
                    method: "POST",
                    body: {email, password},
                });
            }
            await login(email, password);
            navigate("/", {replace: true});
        }catch(err){
            setError(err.message || "Authentication failed");
        }finally{
            setSubmitting(false);
        }
    };

    return (
        <div className="auth-wrapper">
            <form className="card auth-card" onSubmit={handleSubmit}>
                <h1>PatchPriority</h1>
                <p className="muted">
                    {isRegister ? "Create a standard user account": "Sign in to continue"}
                </p>
                {error && <div className="alert error">{error}</div> }

                <label >
                    Email
                    <input type={isRegister ? "email" : "text"} required value={email} onChange={(e)=> setEmail(e.target.value)} placeholder="you@example.com" />
                </label>

                <label >
                    Password
                    <input type="password" required minLength={6} value={password} onChange={(e)=> setPassword(e.target.value)} placeholder="Enter Password" />
                </label>

                <button className="btn primary" type="submit" disabled={submitting}>
                    {submitting? "Please wait...": isRegister?"Create Account":"Sign In"}
                </button>

                <button className="btn link" type="button" onClick={()=>{
                    setIsRegister((prev)=> !prev);
                    setError("");
                }}>
                    {isRegister?"Already have an account? Sign in": "New user? Create an account"}
                </button>
            </form>
        </div>
    );
}

export default LoginPage;