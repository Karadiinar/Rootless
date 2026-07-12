#pragma once

#include "core/local_vault.hpp"

#include <ftxui/component/component.hpp>

#include <optional>
#include <string>
#include <vector>

namespace rootless::tui {

struct IdentitySetupOutcome {
    std::optional<core::LocalVault> vault;
    // Kept alive alongside vault only when vault is set — needed again
    // later for core::LocalVault::enable_contacts(), mirroring the
    // REPL's identical reasoning in src/main.cpp.
    std::optional<crypto::SecureBuffer> password;
};

// A small, self-contained FTXUI component tree deciding the identity for
// this run (persistent create/unlock, or a throwaway one) — run via its
// own ScreenInteractive, separate from and before the main App/
// SessionManager exist. This has to happen first: SessionManager's
// constructor needs an Identity immediately, and this is the one place
// that Identity gets decided interactively, so App itself is never built
// until this screen's loop has already exited with an answer.
//
// Masked password fields use FTXUI's Input(..., InputOption{.password =
// true}) directly, which necessarily means the password sits in a plain
// std::string (FTXUI's Input component's own API, not a SecureBuffer)
// while the user is typing — a brief, acknowledged exception to this
// project's SecureBuffer discipline for secrets, the same "small gap,
// immediately wiped" spirit as contact_store.cpp's own serialization
// comment: the plain string is sodium_memzero'd and copied into a real
// SecureBuffer the instant it's submitted, never held any longer than
// that.
class IdentitySetupScreen {
public:
    IdentitySetupScreen();

    ftxui::Component component();
    void set_exit_callback(std::function<void()> callback);

    // Valid only after the exit callback has fired.
    IdentitySetupOutcome take_outcome() { return std::move(outcome_); }

private:
    ftxui::Component build_menu_screen();
    ftxui::Component build_unlock_screen();
    ftxui::Component build_create_screen();

    void finish(IdentitySetupOutcome outcome);

    bool vault_exists_;
    std::function<void()> exit_callback_;
    IdentitySetupOutcome outcome_;

    // Screen navigation, matching a small Container::Tab: 0 = top menu,
    // 1 = unlock (only reachable if vault_exists_), 2 = create (only
    // reachable if !vault_exists_).
    int top_step_ = 0;
    std::vector<std::string> menu_entries_;
    int menu_selected_ = 0;

    static constexpr int kMaxUnlockAttempts = 3;
    int unlock_attempts_ = 0;
    std::string unlock_password_input_;
    std::string unlock_error_;

    // create_step_ 0 = nickname, 1 = password, 2 = confirm password.
    int create_step_ = 0;
    std::string create_nickname_input_;
    std::string create_password_input_;
    std::string create_confirm_input_;
    std::string create_error_;
};

} // namespace rootless::tui
