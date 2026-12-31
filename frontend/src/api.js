const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "http://localhost:8000").replace(/\/$/,"");

export const getToken=()=>{
    return localStorage.getItem("token");
}

export const setToken=(token)=>{
    if(token){
        localStorage.setItem("token",token);
    }else{
        localStorage.removeItem("token");
    }
}

export const apiFetch = async(path, options = {})=>{
    const token = getToken();
    const headers = {
        ...(options.body ? {"Content-Type": "application/json"}: {}),
        ...(token ? { Authorization : `Bearer ${token}` }: {}),
        ...options.headers,
    };
    const response = await fetch(`${API_BASE_URL}${path}`,{
        ...options,
        headers,
        body:
            options.body && typeof options.body !== "string" ? JSON.stringify(options.body): options.body,
    });

    if (response.status === 204){
        return null
    }

    let data = null;
    try{
        data = await response.json();
    } catch {
        data=null;
    }

    if (!response.ok){
        if (response.status === 401 && !path.includes("/auth/login")){
            setToken(null);
        }
        const message = data?.detail || `Request failed (${response.status})`;
        throw new Error(message);
    }

    return data;
}