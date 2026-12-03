#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QRandomGenerator>
#include <QTest>

#include "core/utils/utilities.h"

// Regression coverage for Utils::killProcessByName().
//
// Callers pass either a bare image name ("tun2socks.exe") or an absolute path.
// IpcServerProcess::start() hands over Utils::permittedProcessPath(), which is
// Utils::executable("tun2socks", true) == applicationDirPath() + "/tun2socks.exe".
//
// Process enumeration (PROCESSENTRY32W::szExeFile) and pkill both report only the
// image file name. Comparing that against an un-normalised absolute path never
// matched, so the call became a silent no-op.
//
// That call is the cleanup intended to reap a tunnel core left behind by a crashed
// GUI (ipc/ipcserverprocess.cpp). The orphaned tun2socks kept the split-default
// routes (0.0.0.0/1 + 128.0.0.0/1) pointed at a process with no uplink and
// blackholed all default-route traffic until the routes were removed by hand
// (issue #2931).
//
// The cases below start a real process with a unique name and ask
// killProcessByName() to terminate it. absolutePathKillsRunningProcess() is the
// regression case: it fails without the fix.

class TestKillProcessByName : public QObject
{
    Q_OBJECT

private:
    // Starts a uniquely-named, self-terminating victim process and returns its
    // absolute path, or an empty string when this system cannot provide one (the
    // caller then skips). The copy keeps a system utility's binary under a unique
    // name, so terminating it can never affect another program.
    QString startVictim(QProcess &victim)
    {
        const QString systemPing =
            QDir::toNativeSeparators(QStringLiteral("C:/Windows/System32/PING.EXE"));
        if (!QFileInfo::exists(systemPing))
            return QString();

        const QString uniqueName =
            QStringLiteral("amnezia_kpbn_%1_%2.exe")
                .arg(QCoreApplication::applicationPid())
                .arg(QRandomGenerator::global()->generate(), 8, 16, QLatin1Char('0'));

        const QString victimPath =
            QDir::toNativeSeparators(QDir(QDir::tempPath()).filePath(uniqueName));

        if (!QFile::copy(systemPing, victimPath))
            return QString();

        victim.setProgram(victimPath);
        victim.setArguments({QStringLiteral("-n"), QStringLiteral("60"),
                             QStringLiteral("127.0.0.1")});
        victim.start();
        if (!victim.waitForStarted(5000)) {
            QFile::remove(victimPath);
            return QString();
        }
        return victimPath;
    }

    void stopVictim(QProcess &victim, const QString &victimPath)
    {
        Utils::killProcessByName(victimPath);
        victim.waitForFinished(5000);
        QFile::remove(victimPath);
    }

private slots:
    void unknownBareNameReportsNothingKilled()
    {
        QVERIFY(!Utils::killProcessByName(QStringLiteral("amnezia-no-such-process-marker")));
    }

    void unknownAbsolutePathReportsNothingKilled()
    {
        QVERIFY(!Utils::killProcessByName(QStringLiteral(
            "C:/Program Files/AmneziaVPN/amnezia-no-such-process-marker.exe")));
    }

    // Invariant: bare names keep working exactly as they did before the fix.
    void bareNameKillsRunningProcess()
    {
        QProcess victim;
        const QString victimPath = startVictim(victim);
        if (victimPath.isEmpty())
            QSKIP("cannot start a victim process on this system");

        const QString bareName = QFileInfo(victimPath).fileName();
        QVERIFY2(Utils::killProcessByName(bareName),
                 qPrintable(QStringLiteral("bare name did not kill: ") + bareName));
        QVERIFY(victim.waitForFinished(5000));
        QFile::remove(victimPath);
    }

    // THE REGRESSION CASE. Before the fix the absolute path was compared against
    // the bare image name, matched nothing, and the process survived.
    void absolutePathKillsRunningProcess()
    {
        QProcess victim;
        const QString victimPath = startVictim(victim);
        if (victimPath.isEmpty())
            QSKIP("cannot start a victim process on this system");

        QVERIFY(QFileInfo(victimPath).isAbsolute());

        QVERIFY2(Utils::killProcessByName(victimPath),
                 qPrintable(QStringLiteral("absolute path did not kill: ") + victimPath));
        QVERIFY(victim.waitForFinished(5000));
        QFile::remove(victimPath);
    }

    void absolutePathWithBackslashesKillsRunningProcess()
    {
        QProcess victim;
        const QString victimPath = startVictim(victim);
        if (victimPath.isEmpty())
            QSKIP("cannot start a victim process on this system");

        QString backslashPath = victimPath;
        backslashPath.replace(QLatin1Char('/'), QLatin1Char('\\'));
        QVERIFY(backslashPath.contains(QLatin1Char('\\')));

        QVERIFY2(Utils::killProcessByName(backslashPath),
                 qPrintable(QStringLiteral("backslash path did not kill: ") + backslashPath));
        QVERIFY(victim.waitForFinished(5000));
        QFile::remove(victimPath);
    }

    // A path to a DIFFERENT binary must not terminate the victim in the same directory.
    void pathOfAnotherBinaryDoesNotMatch()
    {
        QProcess victim;
        const QString victimPath = startVictim(victim);
        if (victimPath.isEmpty())
            QSKIP("cannot start a victim process on this system");

        const QString otherName = QDir::toNativeSeparators(
            QDir(QFileInfo(victimPath).absolutePath())
                .filePath(QStringLiteral("amnezia_kpbn_other_marker.exe")));

        QVERIFY(!Utils::killProcessByName(otherName));
        QCOMPARE(victim.state(), QProcess::Running); // victim must survive

        stopVictim(victim, victimPath);
    }

    // A trailing separator reduces to an empty name; it must not match everything.
    void trailingSeparatorDoesNotKillEverything()
    {
        QProcess victim;
        const QString victimPath = startVictim(victim);
        if (victimPath.isEmpty())
            QSKIP("cannot start a victim process on this system");

        const QString dirOnly = QFileInfo(victimPath).absolutePath() + QLatin1Char('/');
        QVERIFY(!Utils::killProcessByName(dirOnly));
        QCOMPARE(victim.state(), QProcess::Running);

        stopVictim(victim, victimPath);
    }
};

QTEST_GUILESS_MAIN(TestKillProcessByName)
#include "testKillProcessByName.moc"
