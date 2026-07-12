#include "tui/identity_setup_screen.hpp"

#include <ftxui/component/event.hpp>
#include <ftxui/dom/elements.hpp>
#include <ftxui/screen/color.hpp>

#include <sodium.h>

#include <cstring>
#include <utility>

namespace rootless::tui {

namespace {

crypto::SecureBuffer secure_buffer_from_plain_string(std::string& plain) {
    // Copies plain's bytes into a real SecureBuffer, then wipes and clears
    // plain immediately — the plain std::string only ever existed because
    // FTXUI's Input component requires one to bind to; see this file's
    // header comment for the full reasoning.
    crypto::SecureBuffer buffer(plain.size());
    if (!plain.empty()) {
        std::memcpy(buffer.data(), plain.data(), plain.size());
    }
    if (!plain.empty()) {
        sodium_memzero(plain.data(), plain.size());
    }
    plain.clear();
    return buffer;
}

} // namespace

IdentitySetupScreen::IdentitySetupScreen() : vault_exists_(core::LocalVault::exists()) {
    menu_entries_ = vault_exists_
                        ? std::vector<std::string>{"1. Unlock saved identity", "2. Throwaway identity for this run only"}
                        : std::vector<std::string>{"1. Create a persistent identity",
                                                   "2. Throwaway identity for this run only"};
}

void IdentitySetupScreen::set_exit_callback(std::function<void()> callback) { exit_callback_ = std::move(callback); }

void IdentitySetupScreen::finish(IdentitySetupOutcome outcome) {
    outcome_ = std::move(outcome);
    if (exit_callback_) {
        exit_callback_();
    }
}

ftxui::Component IdentitySetupScreen::build_menu_screen() {
    using namespace ftxui;

    auto activate = [this] {
        if (menu_selected_ == 0) {
            top_step_ = vault_exists_ ? 1 : 2;
        } else {
            finish(IdentitySetupOutcome{});
        }
    };

    MenuOption option;
    option.on_enter = activate;
    Component menu = Menu(&menu_entries_, &menu_selected_, option);
    Component with_shortcuts = CatchEvent(menu, [this, activate](Event event) {
        if (event == Event::Character('1')) {
            menu_selected_ = 0;
            activate();
            return true;
        }
        if (event == Event::Character('2')) {
            menu_selected_ = 1;
            activate();
            return true;
        }
        return false;
    });

    return Renderer(with_shortcuts, [with_shortcuts] {
        return vbox({
                   text("Rootless") | bold | center,
                   text(""),
                   text("Set up your identity for this session") | dim | center,
                   text(""),
                   with_shortcuts->Render(),
                   text(""),
                   text("(arrow keys + Enter, or press 1/2)") | dim | center,
               }) |
               center;
    });
}

ftxui::Component IdentitySetupScreen::build_unlock_screen() {
    using namespace ftxui;

    auto try_unlock = [this] {
        crypto::SecureBuffer password = secure_buffer_from_plain_string(unlock_password_input_);
        try {
            core::LocalVault vault = core::LocalVault::load(password);
            IdentitySetupOutcome outcome;
            outcome.vault.emplace(std::move(vault));
            outcome.password.emplace(std::move(password));
            finish(std::move(outcome));
        } catch (const std::exception& e) {
            ++unlock_attempts_;
            if (unlock_attempts_ >= kMaxUnlockAttempts) {
                finish(IdentitySetupOutcome{}); // too many failed attempts -- fall back to a throwaway identity
            } else {
                unlock_error_ = e.what();
            }
        }
    };

    InputOption password_option;
    password_option.password = true;
    password_option.on_enter = try_unlock;
    Component password_input = Input(&unlock_password_input_, "password", password_option);

    Component with_escape = CatchEvent(password_input, [this](Event event) {
        if (event == Event::Escape) {
            top_step_ = 0;
            unlock_error_.clear();
            unlock_attempts_ = 0;
            sodium_memzero(unlock_password_input_.data(), unlock_password_input_.size());
            unlock_password_input_.clear();
            return true;
        }
        return false;
    });

    return Renderer(with_escape, [this, with_escape] {
        Elements body = {
            text("Unlock your saved identity") | bold,
            text(""),
            hbox({text("password: "), with_escape->Render()}) | border,
        };
        if (!unlock_error_.empty()) {
            body.push_back(text(""));
            body.push_back(text(unlock_error_) | color(Color::Red));
        }
        body.push_back(text(""));
        body.push_back(text("(Esc to go back)") | dim);
        return vbox(std::move(body)) | center;
    });
}

ftxui::Component IdentitySetupScreen::build_create_screen() {
    using namespace ftxui;

    auto submit_nickname = [this] { create_step_ = 1; };
    Component nickname_input_component = [&] {
        InputOption option;
        option.on_enter = submit_nickname;
        return Input(&create_nickname_input_, "local nickname (just for your own reference, optional)", option);
    }();

    auto submit_password = [this] { create_step_ = 2; };
    Component password_input_component = [&] {
        InputOption option;
        option.password = true;
        option.on_enter = submit_password;
        return Input(&create_password_input_, "choose a password", option);
    }();

    auto try_create = [this] {
        if (create_password_input_ != create_confirm_input_) {
            create_error_ = "passwords didn't match — try again";
            sodium_memzero(create_password_input_.data(), create_password_input_.size());
            sodium_memzero(create_confirm_input_.data(), create_confirm_input_.size());
            create_password_input_.clear();
            create_confirm_input_.clear();
            create_step_ = 1;
            return;
        }

        crypto::SecureBuffer password = secure_buffer_from_plain_string(create_password_input_);
        sodium_memzero(create_confirm_input_.data(), create_confirm_input_.size());
        create_confirm_input_.clear();

        try {
            core::LocalVault vault = core::LocalVault::create(password, create_nickname_input_);
            create_nickname_input_.clear();
            IdentitySetupOutcome outcome;
            outcome.vault.emplace(std::move(vault));
            outcome.password.emplace(std::move(password));
            finish(std::move(outcome));
        } catch (const std::exception& e) {
            create_error_ = e.what();
            create_step_ = 0;
        }
    };
    Component confirm_input_component = [&] {
        InputOption option;
        option.password = true;
        option.on_enter = try_create;
        return Input(&create_confirm_input_, "confirm password", option);
    }();

    Component steps =
        Container::Tab({nickname_input_component, password_input_component, confirm_input_component}, &create_step_);
    Component with_escape = CatchEvent(steps, [this](Event event) {
        if (event == Event::Escape) {
            top_step_ = 0;
            create_step_ = 0;
            create_error_.clear();
            sodium_memzero(create_password_input_.data(), create_password_input_.size());
            sodium_memzero(create_confirm_input_.data(), create_confirm_input_.size());
            create_nickname_input_.clear();
            create_password_input_.clear();
            create_confirm_input_.clear();
            return true;
        }
        return false;
    });

    return Renderer(with_escape, [this, with_escape] {
        Elements body = {
            text("Create a persistent identity") | bold,
            text(""),
            text("Your identity and any contacts you later choose to save will be stored") | dim,
            text("encrypted on this device, protected only by the password below.") | dim,
            text(""),
            hbox({text("step " + std::to_string(create_step_ + 1) + "/3: "), with_escape->Render()}) | border,
        };
        if (!create_error_.empty()) {
            body.push_back(text(""));
            body.push_back(text(create_error_) | color(Color::Red));
        }
        body.push_back(text(""));
        body.push_back(text("(Enter to continue, Esc to go back)") | dim);
        return vbox(std::move(body)) | center;
    });
}

ftxui::Component IdentitySetupScreen::component() {
    using namespace ftxui;

    Component menu = build_menu_screen();
    Component unlock = build_unlock_screen();
    Component create = build_create_screen();

    return Container::Tab({menu, unlock, create}, &top_step_);
}

} // namespace rootless::tui
