import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./AuthContext";
import ApprovalsPage from "./pages/ApprovalsPage";
import ChatPage from "./pages/ChatPage";
import DashboardPage from "./pages/DashboardPage";
import FindingDetailPage from "./pages/FindingDetailPage";
import LoginPage from "./pages/LoginPage";
import PatchPlansPage from "./pages/PatchPlansPage"

function ProtectedRoute({ children, approverOnly=false}){
    const {user, loading} = useAuth();

    if (loading) {
        return <div className="page"><p className="muted">Checking session...</p></div>;
    }

    if (!user){
        return <Navigate to="/login" replace />;
    }
    
    if(approverOnly && user.role !== "approver"){
        return <Navigate to="/" replace />
    }

    return children;
}

function Navbar(){
    const { user, logout } = useAuth();

    return (
        <header className="navbar">
            <div className="nav-brand">PatchPriority</div>

            <nav className="nav-links">
                <NavLink to="/" end>Dashboard</NavLink>
                <NavLink to="/patch-plans">Patch Plans</NavLink>
                <NavLink to="/chat">AI Assistant</NavLink>

                {user.role === "approver" && (
                    <NavLink to="/approvals">CAB Approvals</NavLink>
                )}
            </nav>

            <div className="nav-user">
                <span className="badge">{user.role}</span>
                <span className="user-email">{user.email}</span>
                <button className="btn small" onClick={logout}>Logout</button>
            </div>
        </header>
    );
}

function AppLayout({ children }){
    return (
        <>
        <Navbar />
        <main className="page">{children}</main>
        </>
    );
}

function App(){
    return (
        <Routes>
            <Route path="/login" element={<LoginPage />} />

            <Route path="/" element={
                <ProtectedRoute>
                    <AppLayout><DashboardPage /></AppLayout>
                </ProtectedRoute>
            } />

            <Route path="/findings/:id" element={
                <ProtectedRoute>
                    <AppLayout><FindingDetailPage /></AppLayout>
                </ProtectedRoute>
            } />
            <Route path="/patch-plans" element={
                <ProtectedRoute>
                    <AppLayout><PatchPlansPage /></AppLayout>
                </ProtectedRoute>
            } />
            <Route path="/chat" element={
                <ProtectedRoute>
                    <AppLayout><ChatPage /></AppLayout>
                </ProtectedRoute>
            } />
            <Route path="/approvals" element={
                <ProtectedRoute approverOnly>
                    <AppLayout><ApprovalsPage /></AppLayout>
                </ProtectedRoute>
            } />
            
            <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
    );

}

export default App;