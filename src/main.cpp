#include "../include/MainWindow.h"

#ifdef _WIN32
int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int showCommand) {
    efc::MainWindow app;
    if (!app.Initialize(instance, showCommand)) {
        ::MessageBoxW(nullptr, L"Eternal Folder Cop konnte nicht gestartet werden.",
                      L"Eternal Folder Cop", MB_OK | MB_ICONERROR);
        return 1;
    }
    return app.RunMessageLoop();
}
#else
int main() { return 1; }
#endif
