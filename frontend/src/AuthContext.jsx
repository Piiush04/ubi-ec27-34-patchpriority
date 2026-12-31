import React, {
    createContext,
    useContext,
    useEffect,
    useState,
} from "react"

import {apiFetch} from "./api";

const AuthContext = createContext(null);
export const AuthProvider = ({ children }) => {
    const [token, setToken] = useState(
        () => localStorage.getItem("token")
    );

    const [user, setUser] = useState(null);

    const [loading, setLoading] = useState(true);

    useEffect(()=>{
        let active = true;

        const fetchUser = async ()=>{
            if(!token) {
                setUser(null);
                setLoading(false);
                return;
            }

            setLoading(true);

            try{
                const data = await apiFetch("/api/auth/me");

                if (active){
                    setUser(data);
                }
            }catch(error){
                console.error("Authentication failed:", error.message);

                if (active){
                    localStorage.removeItem("token");
                    setToken(null);
                    setUser(null);
                }
            }finally{
                if (active) {
                    setLoading(false);
                }
            }
        };

        fetchUser();

        return ()=>{
            active = false;
        };
    }, [token]);

    const login = async (email, password) => {
        const data = await apiFetch("/api/auth/login",{
            method: "POST",
            body: JSON.stringify({
                email,
                password,
            }),
        });

        if (!data?.access_token){
            throw new Error("Access token missing in login response");
        }

        localStorage.setItem("token", data.access_token);
        setToken(data.access_token);

        return data;
    };

    const logout = () => {
        localStorage.removeItem("token");
        setToken(null);
        setUser(null);
    };

    return (
        <AuthContext.Provider 
        value = {{
            token,
            user,
            loading,
            login,
            logout,
        }}
        >{children}</AuthContext.Provider>
    );
};


export const useAuth = () => {
    const context = useContext(AuthContext)

    if(!context){
        throw new Error(
            "useAuth must be used inside AuthProvider"
        );
    }

    return context;
};